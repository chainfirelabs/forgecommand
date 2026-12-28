"""``setup reset --plan | --confirm DIGEST`` (FC-44d1, narrowed by FC-44d3, release folders by FC-49c): undo what install and setup wrote on this machine.

Reset stops and disables the setup's service, then removes setup's own small files and the program's release folders.  It never runs ``rm`` and never deletes a data folder:

* the launcher ``$HOME/.local/bin/forgecommand`` and the unit ``<config home>/systemd/user/forgecommand-workstation.service``, each only when it is a
  regular file (not a symlink) AND a valid ``WorkstationSetupApplyRecord`` (status APPLIED) lists exactly that path with ``applied_sha256`` equal to the
  file's current sha256;
* the wizard's resume record ``wizard.json`` in the setup state root, only while its digest equals the one the wizard recorded beside it
  (``wizard.json.sha256``), and that note with it.  A note with no record beside it is kept;
* every release folder under the release area that holds an ``INSTALLED`` record and passes ``_release_unsafe`` (the launcher's and every other one, whatever its name).
  Release folders are product-owned: what is inside them beyond the ``INSTALLED`` marker is not inventoried.  Each is bound into the plan digest by device and
  inode and by the sha256 of its marker, and is removed only after the service is proven stopped and the launcher is removed.  Just before deleting, apply looks again
  (``_recheck_release``): same device and inode, not a link, marker unchanged, still not unsafe; any difference keeps the folder and says why.  The delete never follows a link.
  A folder that is not provably an install folder is listed as KEEP with its reason.

Each small-file removal is an entry of the plan with its digest, and the unlink is bound to that digest (``_unlink_leaf``).  The controller data folder (configuration, Fleet,
enrolled workers, repositories, results) and the setup evidence are named as kept, by path, in the plan and in the result; the next install finds them.  With ``--delete-data`` the controller data
folder is only NAMED: after the reset has run, the result shows a fresh snapshot (what it holds now and the exact command, ``rm -rf --one-file-system -- <path>``, shell-quoted)
labelled "check this before you run it"; the snapshot is not part of the confirmed plan or its digest.
A folder reached through a symbolic link in its path, or with a mount point at or under it, is never removed or named.  The safety checks (``_release_unsafe``,
``delete_unsafe``, default locations only) are shared by the plan and the removal.  The setup evidence and repositories are never named for deletion.

Records are checked, not obeyed: an apply record counts only when it validates AND the saved canonical plan it names lists the same path with the same
digest.  A program running as the same user that rewrites these records is out of scope: it can already delete the files itself.

If the unit file is missing but systemd still has the service loaded or active, reset keeps the unit, the launcher and the resume record and says so.
``--plan`` changes nothing.  ``--confirm`` recomputes the plan and removes nothing if the digest differs.

FC-49c2 (contract D12(a)): the wizard's menu can ask ``build_plan(..., data="set_aside")`` or ``data="delete"``.  The controller data folder entry then carries the mode, its
device and inode, so the plan digest binds exactly that folder and mode.  ``apply`` runs the data step last, and only when every program removal worked, the launcher and the unit are gone,
systemd says the service is not running, and ``delete_unsafe`` and an ``lstat`` look (same device and inode, a real folder, not a link) still agree with the plan.  ``set_aside`` renames the folder
(``os.rename`` in its own parent, no copying) to ``<name>-removed_<YYYY-MM-DD_HH-MM-SS>``; the time is taken when the rename runs (not in the digest) and an existing target is refused.  ``delete`` removes it
with ``shutil.rmtree`` (never through a link).  Anything unproven keeps the folder untouched with a plain reason.  ``setup reset --delete-data`` on the command line is unchanged: it only names the folder.

FC-49r4 (contract D12(a), run-4 finding R4-1): with ``set_aside`` the setup state root (setup evidence: plans, journals, apply records, the wizard's resume note) is set aside too, the same way
and after the controller data folder: renamed beside itself to ``<name>-removed_<YYYY-MM-DD_HH-MM-SS>``, never deleted or copied, bound into the plan digest by device and inode, with its own
safety checks (``_state_unsafe``).  It runs only when the controller data folder was set aside, so a fresh install finds neither old values nor an old apply record that would conflict
with its own.  The evidence is kept, renamed.  ``keep`` and ``delete`` leave the setup evidence in place (reset adds only the FC-49h supersede events).
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
from pathlib import Path
from typing import Any, Mapping

from . import backup_schedule as bs
from . import file_names
from . import model_change as mc
from . import release_manifest as rm
from .errors import ConductorError, ConfigurationError
from .environment_contracts import canonical_json_bytes
from .setup_wizard import WizardError
from .setup_wizard_steps import ServiceRunner, _NO_MANAGER, run_systemctl
from .workstation_setup import (
    UNIT_NAME, LAUNCHER_NAME, PRODUCT_DIRECTORY, _apply_record, validate_envelope, _open_absolute_dir, _read_at, default_artifact_paths, saved_plan_bytes,
    default_setup_state_root, supersede_by_reset, xdg_paths,
)

CODE = "SETUP_RESET"
DIGEST = re.compile(r"[0-9a-f]{64}")
VERSION = "2"
WIZARD_RECORD = "wizard.json"
INSTALLED_MARKER = "INSTALLED"
NOTE_SUFFIX = ".sha256"       # a sibling file holding the sha256 of the record it sits beside (the wizard writes one for wizard.json)
RELEASE_NOTE = ("Release folders are product-owned: reset removes each one that holds an INSTALLED record and is provably safe, and what is inside them beyond that record is not inventoried.")
DATA_NOTE = (RELEASE_NOTE + " Reset never deletes a data folder. Kept: the controller data folder {controller} (configuration, Fleet, enrolled workers, repositories, results) and the setup evidence {evidence}. "
             "The next install will find them. Add --delete-data to be shown the command that deletes the controller data folder; you run it yourself.")
DATA_DELETE_NOTE = (RELEASE_NOTE + " Reset never deletes a data folder. The commands printed for you delete whole folders and cannot be undone: read what each folder holds first. "
                    "The setup evidence {evidence} is not named, and repositories outside the controller data folder {controller} are not named. If you keep them, the next install will find them.")


DATA_MODES = ("keep", "set_aside", "delete")
DATA_ACTIONS = {"set_aside": "SET_ASIDE", "delete": "DELETE"}
DATA_SET_ASIDE_NOTE = (RELEASE_NOTE + " Your controller data folder {controller} (configuration, Fleet, enrolled workers, repositories, results) is not deleted: once everything else is removed it is renamed "
                       "{controller}-removed_<date and time> beside it, so the next install starts fresh and you can still rename it back. The setup evidence folder {state} (plans, journals, apply records) is "
                       "renamed the same way, to {state}-removed_<date and time>; it is kept, not deleted, and the next install starts with an empty one.")
DATA_SET_ASIDE_KEPT_STATE_NOTE = (RELEASE_NOTE + " Your controller data folder {controller} (configuration, Fleet, enrolled workers, repositories, results) is not deleted: once everything else is removed it is renamed "
                                  "{controller}-removed_<date and time> beside it, so the next install starts fresh and you can still rename it back. The setup evidence {evidence} stays where it is "
                                  "(see its line above for why), so a later setup may refuse to start until you move it aside yourself.")
DATA_DELETE_MODE_NOTE = (RELEASE_NOTE + " Your controller data folder {controller} (configuration, Fleet, enrolled workers, repositories, results) is DELETED once everything else is removed. "
                         "This cannot be undone. The setup evidence {evidence} is kept, and repositories outside that folder are not touched.")
DATA_KEPT_NOTE = (RELEASE_NOTE + " Your controller data folder {controller} is kept (see its line above for why). The setup evidence {evidence} is kept. The next install will find them.")


def _no(code: str, what: str, why: str, nxt: str) -> mc.ModelChangeRefusal:
    return mc.refuse(f"{CODE}_{code}", what + " Nothing more was removed.", why, nxt)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _home(env: Mapping[str, str]) -> Path:
    home = Path(env.get("HOME") or str(Path.home()))
    if not home.is_absolute():
        raise _no("HOME", "HOME is not an absolute path.", "Reset can only find what setup wrote from a fixed, absolute home folder.", "set HOME to your home folder and run the command again.")
    return Path(os.path.normpath(str(home)))


def setup_roots(env: Mapping[str, str]) -> dict[str, Path]:
    home = _home(env)
    configured = env.get("XDG_CONFIG_HOME")
    config_home = Path(os.path.normpath(configured)) if configured and Path(configured).is_absolute() else home / ".config"
    data_configured = env.get("XDG_DATA_HOME")
    data_home = Path(os.path.normpath(data_configured)) if data_configured and Path(data_configured).is_absolute() else home / ".local" / "share"
    launcher, unit = default_artifact_paths(home, config_home / "systemd" / "user")
    return {"launcher": launcher, "unit": unit, "releases": data_home / PRODUCT_DIRECTORY, "state": default_setup_state_root(env),
            "controller": xdg_paths(env)[0].parent}


# ------------------------------------------------------------------------------------------------ looking at files
def look_bytes(path: Path) -> tuple[str, str | None, bytes | None]:
    """``(kind, sha256, content)`` without following a link: ``regular`` (with its digest and the bytes that digest was taken from), ``symlink``, ``missing``,
    ``other`` or ``unreadable``."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return "missing", None, None
    except OSError:
        return "unreadable", None, None
    if stat.S_ISLNK(info.st_mode):
        return "symlink", None, None
    if not stat.S_ISREG(info.st_mode):
        return "other", None, None
    try:
        parent = _open_absolute_dir(path.parent, create=False)
    except ConfigurationError:
        return "unreadable", None, None
    try:
        data, _ = _read_at(parent, path.name, "file")
    except ConfigurationError:
        return "unreadable", None, None
    finally:
        os.close(parent)
    return ("missing", None, None) if data is None else ("regular", _sha(data), data)


def look_path(path: Path) -> tuple[str, str | None]:
    """``(kind, sha256)`` without following a link: ``regular`` (with its digest), ``symlink``, ``missing``, ``other`` or ``unreadable``."""
    kind, digest, _data = look_bytes(path)
    return kind, digest


def _saved_mutations(state: Path, plan_digest: str) -> dict[str, str] | None:
    """path -> sha256 of the mutations in the saved canonical plan ``plan_digest`` (``setup/plans/setup-plan_<mode>_<date>_<time>_<digest12>.json``, or the older ``<digest>.json``), or None when that plan is missing,
    is not a valid plan envelope, is not the canonical bytes of its envelope, or does not hash to ``plan_digest``."""
    directory = state / "setup" / "plans"
    try:
        fd = _open_absolute_dir(directory, create=False)
    except ConfigurationError:
        return None
    try:
        data = saved_plan_bytes(fd, plan_digest)
        if data is None:
            return None
        envelope = validate_envelope(json.loads(data), "WorkstationSetupPlan")     # kind, schema and payload digest; the plan is not re-derived (that needs the installing interpreter)
        if data != canonical_json_bytes(envelope) or envelope["payload_sha256"] != plan_digest:
            return None
        return {item["path"]: item["sha256"] for item in envelope["payload"]["mutations"]}
    except (ConfigurationError, ValueError, UnicodeDecodeError, KeyError, TypeError):
        return None
    finally:
        os.close(fd)


def _apply_payloads(state: Path) -> list[dict[str, Any]]:
    """The payloads of the valid apply records under ``<state>/setup/applies``.  A record that does not validate contributes nothing."""
    found: list[dict[str, Any]] = []
    directory = state / "setup" / "applies"
    try:
        if not stat.S_ISDIR(os.lstat(directory).st_mode):
            return found
        fd = _open_absolute_dir(directory, create=False)
    except (OSError, ConfigurationError):
        return found
    try:
        for name in sorted(os.listdir(fd)):
            if not name.endswith(".json"):
                continue
            try:
                data, _ = _read_at(fd, name, "apply record")
                if data is None:
                    continue
                found.append(_apply_record(json.loads(data))["payload"])
            except (ConfigurationError, ValueError, UnicodeDecodeError):
                continue
    finally:
        os.close(fd)
    return found


def _applied_digests(state: Path) -> dict[str, set[str]]:
    """path -> the applied digests that valid apply records list for it.  An artifact counts only when the saved canonical plan the record names lists the
    same path with the same digest (the record alone is not enough); anything else contributes nothing."""
    found: dict[str, set[str]] = {}
    plans: dict[str, dict[str, str] | None] = {}
    for payload in _apply_payloads(state):
        digest = payload["plan_digest"]
        if digest not in plans:
            plans[digest] = _saved_mutations(state, digest)
        planned = plans[digest]
        if planned is None:
            continue
        for item in payload["artifacts"]:
            if isinstance(item["path"], str) and isinstance(item["applied_sha256"], str) and planned.get(item["path"]) == item["applied_sha256"]:
                found.setdefault(item["path"], set()).add(item["applied_sha256"])
    return found


def _under(root: Path, text: Any) -> bool:
    """True when ``text`` is a normalised absolute path equal to or inside ``root``."""
    return isinstance(text, str) and text.startswith("/") and os.path.normpath(text) == text and _covers(root, Path(text))


def _recorded_elsewhere(roots: dict[str, Path], state: Path) -> dict[str, str]:
    """Every path a valid apply record names outside the fixed default locations, with what it is: the launcher, the unit, a file in the controller's
    configuration folder, or the setup state folder (its journal and backups).  Empty when everything is where reset looks."""
    config = roots["controller"] / "config"
    setup = state / "setup"
    found: dict[str, str] = {}
    for payload in _apply_payloads(state):
        for item in payload["artifacts"]:
            path = item["path"]
            if path in (str(roots["launcher"]), str(roots["unit"])) or _under(config, path) or _under(setup, path):
                pass
            else:
                label = "a command launcher" if str(path).endswith("/" + LAUNCHER_NAME) else "a service unit" if str(path).endswith(".service") else "a file setup wrote"
                found[str(path)] = label
            backup = item["backup"]
            if backup is not None and not _under(setup, backup):
                found[str(backup)] = "a setup backup (setup state folder)"
        journal = payload["journal_path"]
        if not _under(setup, journal):
            found[str(journal)] = "a setup journal (setup state folder)"
    return found


RECORDED_ABSENT_REASON = "recorded, no longer present, nothing to remove"
PATH_BYTES_MAX = 4096        # longer than any path this machine can name: not proven absent
NAME_BYTES_MAX = 255


def absence_unproven(text: Any) -> str:
    """Empty when ``text`` is a plain absolute path that is provably not there; otherwise why that is not proven.  Nothing is followed: each existing folder on the way
    is checked with lstat and must be a real folder (not a link, not a file); a folder that is missing proves the path is missing.  Any other answer (it is there in any
    form, a link on the way, a permission error, an odd string) is "not proven"."""
    if not isinstance(text, str):
        return "it is not a path"
    if "\x00" in text or not text.startswith("/") or text.startswith("//") or os.path.normpath(text) != text:
        return "it is not a plain absolute path"
    try:
        encoded = os.fsencode(text)
    except (UnicodeError, ValueError):
        return "it is not a plain absolute path"
    if len(encoded) > PATH_BYTES_MAX or any(len(part) > NAME_BYTES_MAX for part in encoded.split(b"/")):
        return "it is longer than a path can be"
    current = "/"
    parts = text.split("/")[1:]
    for index, part in enumerate(parts):
        current = os.path.join(current, part)
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            return ""
        except (OSError, ValueError) as exc:
            return f"it could not be checked ({type(exc).__name__})"
        if index == len(parts) - 1:
            return "it is there"
        if stat.S_ISLNK(info.st_mode):
            return f"{current} on the way to it is a symbolic link, which reset never follows"
        if not stat.S_ISDIR(info.st_mode):
            return f"{current} on the way to it is not a folder"
    return "it is there"         # only "/" itself, which normpath keeps


def _custom_locations(roots: dict[str, Path], state: Path) -> list[str]:
    """Every path outside the default locations that a valid apply record names and that is not provably gone, with what it is and why."""
    found = _recorded_elsewhere(roots, state)
    return [f"{path} ({what}; {why})" for path, what in sorted(found.items()) if (why := absence_unproven(path))]


def _recorded_absent(roots: dict[str, Path]) -> list[dict[str, Any]]:
    """Refuses when a recorded path outside the defaults is (or may be) there; otherwise one KEEP entry for each, sorted, so the plan (and its digest) names them.
    These entries carry no removal: nothing reads a path from them to act on."""
    _refuse_custom_locations(roots)
    found = _recorded_elsewhere(roots, roots["state"])
    return [{"what": f"a path an older setup record names outside the default locations ({what})", "path": path, "action": "KEEP", "sha256": None, "reason": RECORDED_ABSENT_REASON,
             "recorded_elsewhere": True} for path, what in sorted(found.items())]


def _recorded_absent_changed(roots: dict[str, Path], plan: dict[str, Any]) -> str:
    """Checked by ``apply`` before it changes anything: empty when every recorded path outside the defaults is still provably gone and the list is the one the plan named."""
    try:
        current = _recorded_absent(roots)
    except ConductorError as exc:
        return str(exc)
    named = {entry["path"] for entry in plan["entries"] if not entry.get("recorded_elsewhere")}
    if [entry["path"] for entry in current if entry["path"] not in named] != [entry["path"] for entry in plan["entries"] if entry.get("recorded_elsewhere")]:
        return "The setup records changed after the plan was made, so reset removed nothing. Run reset --plan again and read it."
    return ""


def _refuse_custom_locations(roots: dict[str, Path]) -> None:
    custom = _custom_locations(roots, roots["state"])
    if custom:
        raise mc.refuse(f"{CODE}_CUSTOM_LOCATION", "A setup record names files that are not in the default locations, so reset removed nothing. Reset will not touch: " + "; ".join(custom) + ".",
                        "Reset only removes things at the standard places on this machine (the launcher in ~/.local/bin, the service unit in the user systemd folder, the setup state folder and the install area), "
                        "because it cannot tell for a path found in a record whether the file is yours. A recorded path that is provably gone does not stop reset; one that is there, or cannot be checked, does.",
                        "remove those files yourself (the install guide lists the commands), or set up again at the default locations and run reset again.")


def _decide(path: Path, applied: dict[str, set[str]], what: str, content: dict[str, bytes | None] | None = None) -> dict[str, Any]:
    """The decision for one file.  ``content``, when given, receives the bytes the digest was taken from, so a caller can read them without opening the path again."""
    kind, digest, data = look_bytes(path)
    if content is not None:
        content["data"] = data
    entry: dict[str, Any] = {"what": what, "path": str(path), "action": "KEEP", "sha256": digest}
    if kind == "missing":
        entry["reason"] = "not there, nothing to remove"
    elif kind == "symlink":
        entry["reason"] = "it is a symbolic link, which reset never follows or removes; kept"
    elif kind != "regular":
        entry["reason"] = "it is not a plain file; kept"
    elif digest in applied.get(str(path), set()):
        entry["action"], entry["reason"] = "REMOVE", "written by setup and unchanged since"
    elif str(path) in applied:
        entry["reason"] = "changed since setup, kept"
    else:
        entry["reason"] = "not written by setup, kept"
    return entry


# The interpreter names a launcher may run: ``python`` (written now) and ``python3`` (written by releases whose installer ran the venv's ``python3``).
# Only these two, only directly in a release's own ``venv/bin``; anything else is not a release this machine installed.
RELEASE_INTERPRETER_NAMES = ("python", "python3")


def is_release_interpreter(parts: tuple[str, ...], base: Path) -> bool:
    """Whether the path ``parts`` is ``<base>/<name>/venv/bin/<python or python3>`` (a lexical test: nothing is opened and no link is followed)."""
    return (len(parts) == len(base.parts) + 4 and Path(*parts[:len(base.parts)]) == base and parts[-3:-1] == ("venv", "bin")
            and parts[-1] in RELEASE_INTERPRETER_NAMES)


def _release_target(roots: dict[str, Path], launcher_bytes: bytes | None) -> tuple[Path | None, str]:
    """The release folder the (removable) launcher names, or None and the reason it is not removable.  ``launcher_bytes`` are the bytes whose digest was
    verified (read once, through the no-follow descriptor); the path is not opened again."""
    try:
        text = (launcher_bytes or b"").decode("utf-8")
        line = next(item for item in text.splitlines() if item.startswith("exec "))
        interpreter = Path(shlex.split(line)[1])
    except (OSError, UnicodeDecodeError, StopIteration, ValueError, IndexError):
        return None, "the launcher does not name a release folder"
    parts = interpreter.parts
    base = roots["releases"]
    if not is_release_interpreter(parts, base):
        return None, "the launcher's interpreter is not inside the release folder area of this machine"
    name = parts[len(base.parts)]
    if name in {"", ".", ".."} or "/" in name or name.startswith("."):
        return None, "the release folder name is not a plain name"
    release = base / name
    reason = _release_unsafe(roots, release)
    return (None, reason) if reason else (release, "")


def _release_unsafe(roots: dict[str, Path], release: Path) -> str:
    """Why this folder may not be removed, or the empty string.  The plan and the removal both use this one check."""
    base = roots["releases"]
    if release.parent != base or release.name in {"", ".", ".."} or release.name.startswith(".") or "/" in release.name:
        return "the release folder is not one plain folder name under the release area; kept"
    try:
        info = os.lstat(release)
    except OSError:
        return "the release folder is not there"
    if not stat.S_ISDIR(info.st_mode):
        return "the release folder is not a real folder (a link or a file); kept"
    marker_kind, _ = look_path(release / INSTALLED_MARKER)
    if marker_kind != "regular":
        return "it has no INSTALLED record, so it is not provably an install folder; kept"
    hazard = _folder_hazard(release)
    if hazard:
        return hazard
    real_release = Path(os.path.realpath(release))
    for label in ("controller", "state"):
        root = roots[label]
        real_root = Path(os.path.realpath(root))
        for inner, outer in ((root, release), (real_root, real_release)):
            if inner == outer or outer in inner.parents:
                return f"it contains the {label.replace('state', 'setup state')} root, which holds your data; kept"
    return ""


# ------------------------------------------------------------------------------------------------ links and mounts (S1)
MOUNTINFO_PATH = "/proc/self/mountinfo"


def _unescape_mount(text: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), text)


def _mount_points() -> list[str] | None:
    """Every mount point on this machine, from the kernel's mount table (this sees a bind mount on the same file system, which a device comparison does not),
    or None when the table cannot be read."""
    try:
        with open(MOUNTINFO_PATH, encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return None
    points: list[str] = []
    for line in lines:
        fields = line.split(" ")
        if len(fields) < 5:
            return None
        points.append(os.path.normpath(_unescape_mount(fields[4])))
    return points


def _folder_hazard(path: Path) -> str:
    """Why a delete command must not be printed for this folder (reached through a link, or a mount point at or under it), or the empty string."""
    real = Path(os.path.realpath(path))
    if real != path:
        return (f"it is reached through a symbolic link in its path (it really is {real}), so a command typed with this path could delete a different folder than the one you read; kept. "
                f"Look at the real folder yourself, and delete it by hand only if you are sure it is the one you mean")
    points = _mount_points()
    if points is None:
        return "the list of mounts could not be read, so reset cannot tell whether another file system is mounted inside it; kept. Check it with `findmnt`, then delete it by hand if you are sure"
    inside = sorted(point for point in points if _covers(path, Path(point)))
    if inside:
        return (f"a mount point lies at or under it ({inside[0]}), and a recursive delete could reach the mounted files outside this folder; kept. "
                f"Unmount it first (or delete the folder's own files by hand, leaving the mount alone), then run reset again")
    return ""


# ------------------------------------------------------------------------------------------------ the controller root (--delete-data)
def _covers(outer: Path, inner: Path) -> bool:
    return inner == outer or outer in inner.parents


def delete_unsafe(env: Mapping[str, str], roots: dict[str, Path]) -> str:
    """Why the controller root may not be deleted, or the empty string.  The plan and the removal both use this one check (literal path and realpath)."""
    root = roots["controller"]
    try:
        info = os.lstat(root)
    except FileNotFoundError:
        return "not there, nothing to remove"
    except OSError:
        return "it cannot be read; kept"
    if stat.S_ISLNK(info.st_mode):
        return "the controller root is a symbolic link, which reset never follows or removes; kept"
    if not stat.S_ISDIR(info.st_mode):
        return "the controller root is not a real folder; kept"
    real = Path(os.path.realpath(root))
    if real != root:
        return "the controller root is reached through a link in its path; kept"
    home = _home(env)
    protected = {"your home folder": home, "the setup state root": roots["state"], "the release folder area": roots["releases"],
                 "the configuration home of the service unit": roots["unit"].parents[2]}
    for candidate in (root, real):
        if candidate == Path(candidate.anchor):
            return "the controller root is the top of the file system; kept"
        for label, protect in protected.items():
            for guarded in (protect, Path(os.path.realpath(protect))):
                if _covers(candidate, guarded):
                    return f"the controller root is, or holds, {label}; kept"
    hazard = _folder_hazard(root)
    if hazard:
        return hazard
    other_device = _other_device(root)
    if other_device:
        return f"it holds a mount point or an entry on another device ({other_device}); kept"
    config = root / "config"
    if not any(_covers(config, Path(path)) and Path(path) != config for path in _applied_digests(roots["state"])):
        return "no setup apply record lists a file setup wrote in its config folder, so it is not provably a controller root; kept"
    return ""


def _state_unsafe(env: Mapping[str, str], roots: dict[str, Path]) -> str:
    """Why the setup state root may not be set aside, or the empty string.  Shared by the plan and the rename; the same kind of checks as ``delete_unsafe``."""
    root = roots["state"]
    try:
        info = os.lstat(root)
    except FileNotFoundError:
        return "it is not there, nothing to set aside"
    except OSError:
        return "it cannot be read; kept"
    if stat.S_ISLNK(info.st_mode):
        return "the setup state folder is a symbolic link, which reset never follows or renames; kept"
    if not stat.S_ISDIR(info.st_mode):
        return "the setup state folder is not a real folder; kept"
    real = Path(os.path.realpath(root))
    if real != root:
        return "the setup state folder is reached through a link in its path; kept"
    protected = {"your home folder": _home(env), "the controller data folder": roots["controller"], "the release folder area": roots["releases"],
                 "the configuration home of the service unit": roots["unit"].parents[2]}
    for candidate in (root, real):
        if candidate == Path(candidate.anchor):
            return "the setup state folder is the top of the file system; kept"
        for label, protect in protected.items():
            for guarded in (protect, Path(os.path.realpath(protect))):
                if _covers(candidate, guarded):
                    return f"the setup state folder is, or holds, {label}; kept"
    hazard = _folder_hazard(root)
    if hazard:
        return hazard
    other_device = _other_device(root)
    if other_device:
        return f"it holds a mount point or an entry on another device ({other_device}); kept"
    return ""


def _other_device(root: Path) -> str:
    """The first path under ``root`` that is on a different device than ``root`` itself, or the empty string."""
    try:
        dev = os.lstat(root).st_dev
        for here, dirs, files in os.walk(root, followlinks=False):
            for name in dirs + files:
                if _stat_at_path(os.path.join(here, name)).st_dev != dev:
                    return os.path.join(here, name)
    except OSError:
        return "it could not be read completely"
    return ""


def _stat_at_path(path: str) -> os.stat_result:
    return os.lstat(path)


def _measure(path: str) -> tuple[int, int]:
    """(entries, bytes) beneath a folder, never following a link; a link counts as one entry with no bytes."""
    count = size = 0
    for here, dirs, files in os.walk(path, followlinks=False):
        for name in dirs:
            if os.path.islink(os.path.join(here, name)):
                count += 1
        for name in files:
            count += 1
            try:
                info = os.lstat(os.path.join(here, name))
            except OSError:
                continue
            if stat.S_ISREG(info.st_mode):
                size += info.st_size
    return count, size


def _contents(root: Path) -> list[dict[str, Any]]:
    """Each top-level child of the root: name, kind (by lstat), entries and bytes beneath it."""
    items: list[dict[str, Any]] = []
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return items
    for name in names:
        path = os.path.join(root, name)
        try:
            info = os.lstat(path)
        except OSError:
            items.append({"name": name, "kind": "unreadable", "files": 0, "bytes": 0})
            continue
        if stat.S_ISLNK(info.st_mode):
            items.append({"name": name, "kind": "symlink", "files": 1, "bytes": 0})
        elif stat.S_ISDIR(info.st_mode):
            count, size = _measure(path)
            items.append({"name": name, "kind": "directory", "files": count, "bytes": size})
        else:
            items.append({"name": name, "kind": "file" if stat.S_ISREG(info.st_mode) else "other", "files": 1, "bytes": info.st_size if stat.S_ISREG(info.st_mode) else 0})
    return items


# ------------------------------------------------------------------------------------------------ what systemd says about the unit
SHOW_KEYS = ("FragmentPath", "ActiveState", "UnitFileState", "DropInPaths")
_SHOW_ARGS = [arg for key in SHOW_KEYS for arg in ("-p", key)]
_LINK_DIRECTORIES = (".wants", ".requires")


def _enablement_links(unit_directory: Path) -> list[dict[str, Any]] | None:
    """The entries named ``UNIT_NAME`` inside the ``*.wants`` / ``*.requires`` folders of the unit's folder (path and target; never followed), or None when unreadable."""
    links: list[dict[str, Any]] = []
    try:
        names = sorted(os.listdir(unit_directory))
        for name in names:
            if not name.endswith(_LINK_DIRECTORIES):
                continue
            folder = unit_directory / name
            if not stat.S_ISDIR(os.lstat(folder).st_mode):
                continue
            candidate = folder / UNIT_NAME
            try:
                info = os.lstat(candidate)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(info.st_mode):
                links.append({"path": str(candidate), "kind": "symlink", "target": os.readlink(candidate)})
            else:
                links.append({"path": str(candidate), "kind": "not a link", "target": None})
    except OSError:
        return None
    return links


def systemd_view(env: Mapping[str, str], roots: dict[str, Path], runner: ServiceRunner) -> dict[str, Any]:
    """What systemd says about the unit, read only, through the runner: ``{"state": "ok", FragmentPath, ActiveState, UnitFileState, links}`` or a ``state`` that
    says why it could not be read (``no_systemctl``, ``no_manager``, ``unreadable``).  Anything not understood is ``unreadable`` (fail closed)."""
    found = shutil.which("systemctl", path=env.get("PATH"))
    if found is None:
        return {"state": "no_systemctl"}
    try:
        code, text = runner([found, "--user", "show", UNIT_NAME, *_SHOW_ARGS], dict(env))
    except Exception:    # the runner's own failure (for example a timeout) means systemd did not answer; nothing is assumed
        return {"state": "no_manager"}
    if code != 0:
        return {"state": "no_manager" if _NO_MANAGER.search(text or "") else "unreadable"}
    values: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        key, separator, value = line.partition("=")
        if not separator or key not in SHOW_KEYS or key in values:
            return {"state": "unreadable"}
        values[key] = value
    if set(values) != set(SHOW_KEYS) or not values["ActiveState"]:
        return {"state": "unreadable"}
    links = _enablement_links(roots["unit"].parent)
    if links is None:
        return {"state": "unreadable"}
    return {"state": "ok", **values, "links": links}


def _check_command(command: str) -> str:
    return f"systemctl --user {command} {UNIT_NAME}"


_UNAVAILABLE = {
    "no_systemctl": "systemctl is not installed here, so reset cannot check or stop the service; kept. Stop the service yourself, then run reset again",
    "no_manager": "the systemd user service manager could not be reached, so reset cannot check or stop the service; kept. Log in through a normal session (a desktop login, or ssh) and run reset again",
    "unreadable": ("systemd's answer about the service could not be read, so reset cannot tell what it would be stopping; kept. Look at it with "
                   f"`systemctl --user show {UNIT_NAME} -p FragmentPath -p ActiveState -p UnitFileState -p DropInPaths`, then run reset again"),
}

# ------------------------------------------------------------------------------------------------ digest notes (R-S6)
def _note_path(path: Path) -> Path:
    return path.with_name(path.name + NOTE_SUFFIX)


def _read_note(path: Path) -> tuple[str, str | None]:
    """``(state, digest)`` of the digest note beside ``path``: ``absent``, ``invalid`` (a link, not a plain file, or not one 64-hex-digit line) or ``ok``."""
    note = _note_path(path)
    kind, _ = look_path(note)
    if kind == "missing":
        return "absent", None
    if kind != "regular":
        return "invalid", None
    try:
        parent = _open_absolute_dir(note.parent, create=False)
        try:
            data, _ = _read_at(parent, note.name, "digest note")
        finally:
            os.close(parent)
        text = (data or b"").decode("ascii").strip()
    except (ConfigurationError, UnicodeDecodeError):
        return "invalid", None
    return ("ok", text) if DIGEST.fullmatch(text) else ("invalid", None)


def _matches_note(path: Path) -> tuple[str, str | None]:
    """``(verdict, digest)`` for a plain file ``path``: ``match`` (its digest equals the recorded one), ``changed``, ``unrecorded`` (no usable note) -
    ``digest`` is the file's current sha256."""
    _kind, digest = look_path(path)
    state, recorded = _read_note(path)
    if state != "ok":
        return "unrecorded", digest
    return ("match" if digest == recorded else "changed"), digest


# ------------------------------------------------------------------------------------------------ the plan
_NOT_RUNNING = ("inactive", "failed")


def _service_still_there(view: dict[str, Any]) -> str:
    """What systemd still has of the service (``loaded from ...`` or its active state), or the empty string when it has nothing loaded and nothing running."""
    if view["FragmentPath"]:
        return f"loaded from {view['FragmentPath']}"
    if view["ActiveState"] not in _NOT_RUNNING:
        return f"'{view['ActiveState']}'"
    return ""


def _keep_all(entries: list[dict[str, Any]], reason: str) -> None:
    for entry in entries:
        if entry["action"] == "REMOVE":
            entry["action"], entry["reason"] = "KEEP", reason


def _holds(contents: list[dict[str, Any]]) -> list[str]:
    return [f"{item['name']} ({item['kind']}, {item['files']} {'entry' if item['files'] == 1 else 'entries'}, {item['bytes']} bytes)" for item in contents] or ["nothing (the folder is empty)"]


CHECK_LABEL = "check this before you run it"


def _folder_entry(what: str, path: Path, folder: str, why: str) -> dict[str, Any]:
    """A folder reset only names: it is kept.  The entry carries no listing and no command; those are a fresh snapshot made after the reset (``snapshot_entry``)."""
    return {"what": what, "path": str(path), "action": "KEEP", "sha256": None, "reason": why, "folder": folder}


def _release_folders(roots: dict[str, Path], launcher_release: Path | None) -> list[dict[str, Any]]:
    """Every folder (or link) directly under the release area, whatever its name: REMOVE when it holds an INSTALLED record and ``_release_unsafe`` finds nothing,
    otherwise KEEP with the reason.  A REMOVE entry carries the device and inode of the folder and the sha256 of its marker, so the plan digest binds them."""
    base = roots["releases"]
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return []
    found: list[dict[str, Any]] = []
    for name in names:
        path = base / name
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)):
            continue
        entry: dict[str, Any] = {"what": "a release folder" + (" (the one the launcher names)" if path == launcher_release else ""), "path": str(path), "action": "KEEP", "sha256": None}
        unsafe = _release_unsafe(roots, path)
        if unsafe:
            entry["reason"] = unsafe
        else:
            entry.update(action="REMOVE", sha256=look_path(path / INSTALLED_MARKER)[1], device=info.st_dev, inode=info.st_ino, folder="release",
                         reason="an install folder (it holds an INSTALLED record); product-owned, so its contents beyond the marker are not inventoried. Removed only after the service is proven stopped and the launcher is removed")
        found.append(entry)
    return found


_BACKUP_UNIT = re.compile(re.escape(bs.NAME_PREFIX) + r"[0-9a-f]{10}")
_BACKUP_WRITTEN = "written by `forgecommand backup schedule` for this controller and unchanged since"


def _backup_unit_entries(roots: dict[str, Path]) -> list[dict[str, Any]]:
    """Every ``forgecommand-backup-*.service`` and ``.timer`` in the user unit folder whose first line is the header ``backup schedule`` writes for this controller root.

    REMOVE when every file of the pair is still exactly what ``backup schedule`` rendered; when any file of a pair was changed, the whole pair is KEEP (the changed file is
    named) so a kept timer never runs a removed service.  A file with another root's header, a link, or any other name is not this reset's business and is not listed."""
    folder = roots["unit"].parent
    try:
        listed = sorted(os.listdir(folder))
    except OSError:
        return []
    candidates = {roots["controller"], roots["controller"].resolve()}
    units: dict[str, dict[str, Any]] = {}
    for file_name in listed:
        name, _dot, kind = file_name.rpartition(".")
        if kind not in ("service", "timer") or _BACKUP_UNIT.fullmatch(name) is None:
            continue
        found, digest, data = look_bytes(folder / file_name)
        if found != "regular" or data is None:
            continue
        first = data.split(b"\n", 1)[0].decode("utf-8", "replace")
        root = next((candidate for candidate in sorted(candidates, key=str) if first == bs.header_line(candidate)), None)
        if root is not None:
            units.setdefault(name, {})[kind] = (folder / file_name, digest, data, root)
    entries: list[dict[str, Any]] = []
    for name, files in units.items():
        intact = {kind: bs.unit_untouched(kind, item[3], name, item[2]) for kind, item in files.items()}
        for kind in ("timer", "service"):
            if kind not in files:
                continue
            path, digest, _data, _root = files[kind]
            entry: dict[str, Any] = {"what": f"the backup schedule's {kind} unit", "path": str(path), "action": "KEEP", "sha256": digest, "backup_unit": name}
            if all(intact.values()):
                entry["action"], entry["reason"] = "REMOVE", _BACKUP_WRITTEN
            elif not intact[kind]:
                entry["reason"] = "changed since `forgecommand backup schedule` wrote it, kept"
            else:
                entry["reason"] = "kept with the other file of this backup schedule, which was changed since it was written"
            entries.append(entry)
    return entries


def _remove_backup_units(env: Mapping[str, str], plan: dict[str, Any], runner: ServiceRunner, removed: list[str], problems: list[str], service: list[dict[str, Any]]) -> None:
    """Stop and disable each planned backup timer through the runner, then remove its unit files, each only while it is still the file the plan saw."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for entry in plan["entries"]:
        if entry.get("backup_unit") and entry["action"] == "REMOVE":
            groups.setdefault(entry["backup_unit"], []).append(entry)
    found = shutil.which("systemctl", path=env.get("PATH")) if groups else None
    changed = False
    for name, entries in groups.items():
        paths = " and ".join(entry["path"] for entry in entries)
        if any(look_path(Path(entry["path"])) != ("regular", entry["sha256"]) for entry in entries):
            problems.append(f"{paths} was kept because a backup unit changed after the plan was made, so the backup timer was not stopped. Run reset --plan again and read it.")
            continue
        if any(entry["path"].endswith(".timer") for entry in entries):
            command = f"systemctl --user disable --now {name}.timer"
            if found is None:
                problems.append(f"{paths} was kept because systemctl is not installed here, so the backup timer could not be stopped first. Run `{command}` yourself, then run reset again.")
                continue
            try:
                code, text = runner([found, "--user", "disable", "--now", f"{name}.timer"], dict(env))
            except (OSError, WizardError) as exc:    # a runner failure (a timeout is a WizardError) is a failed step, never a reason to go on removing things
                code, text = 1, str(exc)
            said = " ".join((text or "").split())[:200]
            service.append({"step": "disable", "command": command, "exit_code": code, "said": said})
            if code != 0:
                problems.append(f"{paths} was kept because the backup timer could not be stopped and disabled ({said or 'exit ' + str(code)}). "
                                f"Run `{command}` yourself once your service manager answers, then run reset again.")
                continue
        for entry in entries:
            try:
                _unlink_if_unchanged(entry)
                removed.append(entry["path"])
                changed = True
            except (mc.ModelChangeRefusal, OSError, ConfigurationError) as exc:
                problems.append(f"{entry['path']} was not removed: {exc}")
    if changed:
        try:
            code, text = runner([found or "systemctl", "--user", "daemon-reload"], dict(env))
        except (OSError, WizardError) as exc:
            code, text = 1, str(exc)
        if code != 0:
            problems.append(f"The backup unit files were removed, but the service manager did not reload ({' '.join((text or '').split())[:200] or 'no answer'}). "
                            "Run `systemctl --user daemon-reload` yourself so it forgets them.")


def _recheck_release(roots: dict[str, Path], entry: dict[str, Any]) -> str:
    """Why this release folder may no longer be removed (it differs from the plan), or the empty string.  Uses ``os.lstat``; nothing is followed."""
    path = Path(entry["path"])
    try:
        info = os.lstat(path)
    except OSError:
        return "it is no longer there"
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        return "it is now a link or not a folder, so it is not the folder the plan named"
    if (info.st_dev, info.st_ino) != (entry.get("device"), entry.get("inode")):
        return "it was replaced by a different folder after the plan was made"
    kind, digest = look_path(path / INSTALLED_MARKER)
    if (kind, digest) != ("regular", entry["sha256"]):
        return "its INSTALLED record changed after the plan was made"
    return _release_unsafe(roots, path)


def make_owner_writable(path: str, top: str, device: int) -> None:
    """Add the owner's write permission (and, for a folder, read and enter) to ``path``: only when it is inside ``top``, owned by this user, not a link and on the same
    file system as ``top``.  Anything else is left exactly as it is, so a file another user owns still stops the delete with its own plain reason."""
    try:
        if os.path.commonpath([path, top]) != top:
            return
        info = os.lstat(path)
    except (OSError, ValueError):
        return
    if stat.S_ISLNK(info.st_mode) or info.st_uid != os.geteuid() or info.st_dev != device:
        return
    wanted = 0o700 if stat.S_ISDIR(info.st_mode) else 0o200
    if info.st_mode & wanted != wanted:
        try:
            os.chmod(path, stat.S_IMODE(info.st_mode) | wanted)
        except OSError:
            pass


def remove_tree(root: Path | str) -> None:
    """``shutil.rmtree`` for a folder setup removes (Delete, Reset, Start over).  The agent tool keeps a cache here whose folders are read-only (mode 0555), and git keeps its
    object files read-only, so a plain ``rmtree`` stops at the first one and leaves the folder half deleted.  This adds owner write permission (u+w, nothing else) to a
    read-only folder or file this user owns inside the tree, then deletes.  It never follows a link, never leaves the tree, never crosses to another file system and never
    changes anything another user owns.  Run again on a half-deleted folder it finishes the job.  Raises what ``rmtree`` raises."""
    top = os.path.abspath(root)
    if os.path.islink(top):
        raise OSError(f"{top} is a symbolic link, which delete never follows")
    try:
        device = os.lstat(top).st_dev
    except OSError:
        shutil.rmtree(top)       # raises the plain reason (not there, or no permission)
        return
    make_owner_writable(top, top, device)
    for here, dirs, _files in os.walk(top, followlinks=False):
        for name in dirs:
            make_owner_writable(os.path.join(here, name), top, device)

    def retry(func: Any, path: str, exc: BaseException) -> None:
        if not isinstance(exc, PermissionError):
            raise exc
        make_owner_writable(os.path.dirname(path), top, device)
        make_owner_writable(path, top, device)
        func(path)       # still refused: the error goes to the caller

    shutil.rmtree(top, onexc=retry)       # never follows a link: a symbolic-link root is refused, and links inside are removed, not entered


def _before_release_delete(path: Path) -> None:
    """No-op; the place where tests act between the last check and the delete."""


def _remove_release(roots: dict[str, Path], entry: dict[str, Any], removed: list[str], problems: list[str]) -> None:
    path = Path(entry["path"])
    why = _recheck_release(roots, entry)
    if why:
        problems.append(f"{path} was kept: {why}. Run reset --plan again and read it.")
        return
    _before_release_delete(path)
    try:
        remove_tree(path)
    except OSError as exc:
        left = "some of it may already be gone" if os.path.lexists(path) else "it is gone"
        problems.append(f"{path} could not be fully removed ({exc}); {left}. Not counted as removed. Fix the cause, then run reset --plan again.")
        return
    if os.path.lexists(path):
        problems.append(f"{path} is still there after the delete, so it is not counted as removed. Run reset --plan again.")
        return
    removed.append(str(path))


def snapshot_entry(entry: dict[str, Any], path: Path) -> dict[str, Any]:
    """What the folder holds now and the command that deletes it, made after the reset ran; not part of the confirmed plan."""
    return {"what": entry["what"], "path": entry["path"], "label": CHECK_LABEL, "command": f"rm -rf --one-file-system -- {shlex.quote(str(path))}", "holds": _holds(_contents(path))}


def _data_entry(env: Mapping[str, str], roots: dict[str, Path], kept: dict[str, Any], mode: str) -> dict[str, Any]:
    """The controller data folder's entry for ``set_aside`` or ``delete``: bound by device and inode when ``delete_unsafe`` finds nothing, otherwise the KEEP entry with the reason."""
    unsafe = delete_unsafe(env, roots)
    if unsafe:
        kept["reason"] = f"your data folder is kept, not {'set aside' if mode == 'set_aside' else 'deleted'}: {unsafe}"
        return kept
    info = os.lstat(roots["controller"])
    what = ("it is renamed <name>-removed_<date and time> beside itself (never deleted, never copied) after every program removal worked and the service is proven stopped; the name is made when the reset runs"
            if mode == "set_aside" else "it is deleted, and this cannot be undone, after every program removal worked and the service is proven stopped")
    return {"what": kept["what"], "path": str(roots["controller"]), "action": DATA_ACTIONS[mode], "sha256": None, "reason": f"your data; {what}. Repositories outside it and the setup evidence are not affected",
            "folder": "controller", "data_mode": mode, "device": info.st_dev, "inode": info.st_ino}


def build_plan(env: Mapping[str, str], delete_data: bool = False, runner: ServiceRunner | None = None, data: str = "keep") -> dict[str, Any]:
    if data not in DATA_MODES:
        raise ValueError(f"unknown data mode {data!r}")
    if data != "keep":
        delete_data = False       # a data mode already decides what happens to the folder; the old print-the-command flag does not combine with it
    roots = setup_roots(env)
    recorded_absent = _recorded_absent(roots)        # refuses while any recorded path outside the defaults is there (or cannot be checked)
    applied = _applied_digests(roots["state"])
    unit = _decide(roots["unit"], applied, "the background service unit")
    launcher_content: dict[str, bytes | None] = {"data": None}
    launcher = _decide(roots["launcher"], applied, "the command launcher", launcher_content)
    wizard = _decide_wizard(roots["state"] / WIZARD_RECORD)
    if unit["action"] == "REMOVE":
        # The removal stops the service, so the plan binds what systemd says about it (read only); the digest then covers it.
        view = systemd_view(env, roots, runner or run_systemctl)
        unit["systemd"] = view
        if view["state"] != "ok":
            unit["action"], unit["reason"] = "KEEP", _UNAVAILABLE[view["state"]]
        elif view["DropInPaths"].strip():
            unit["action"] = "KEEP"
            unit["reason"] = (f"systemd applies drop-in files to {UNIT_NAME} ({', '.join(view['DropInPaths'].split())}); setup writes none, so they were not written by setup and could change what the service runs. "
                              "Kept, and the service is not stopped. Look at them with "
                              f"`systemctl --user cat {UNIT_NAME}`, remove them yourself if they are not yours to keep, then run reset again")
        elif view["FragmentPath"] != str(roots["unit"]):
            unit["action"] = "KEEP"
            unit["reason"] = (f"systemd has loaded a different unit named {UNIT_NAME} (from {view['FragmentPath'] or 'no file'}), not the file setup wrote here; kept, and the service is not stopped. "
                              f"Check which unit is loaded with `systemctl --user show {UNIT_NAME} -p FragmentPath`, then run reset again")
        if unit["action"] == "KEEP" and launcher["action"] == "REMOVE":
            launcher["action"], launcher["reason"] = "KEEP", "the background service was not proven stopped, so the launcher it uses is kept"
    elif look_path(roots["unit"])[0] == "missing" and launcher["action"] == "REMOVE":
        # S3: no unit file does not mean no service.  systemd may still have it loaded or running, and it would be running the launcher.
        view = systemd_view(env, roots, runner or run_systemctl)
        unit["systemd"] = view
        if view["state"] != "ok":
            unit["reason"] = _UNAVAILABLE[view["state"]]
            _keep_all([launcher, *wizard], "kept with the service unit, because systemd could not be asked whether the service still runs; see the unit line")
        elif _service_still_there(view):
            unit["reason"] = (f"the unit file is gone, but systemd still reports {UNIT_NAME} as {_service_still_there(view)}, so the launcher and the resume record are kept too, "
                              f"because the service may still be running them. Stop it with `{_check_command('stop')}`, check that `{_check_command('is-active')}` says inactive, "
                              "run `systemctl --user daemon-reload`, then run reset again")
            _keep_all([launcher, *wizard], "kept with the service unit, because systemd still reports the service; see the unit line")
    if unit["action"] == "KEEP" and look_path(roots["unit"])[0] != "missing" and launcher["action"] == "REMOVE":
        # The unit file is there and stays (changed, not written by setup, a link ...): the launcher stays with it.
        launcher["action"], launcher["reason"] = "KEEP", "the background service unit is kept, so the launcher it uses is kept"
    release: Path | None = None
    if launcher["action"] == "REMOVE":
        release, release_note = _release_target(roots, launcher_content["data"])
    elif look_path(roots["launcher"])[0] == "missing":
        release_note = f"the launcher is gone, so reset cannot tell which release folder it named; look in {roots['releases']} and delete the one you no longer need yourself"
    else:
        release_note = "the launcher is kept"
    entries: list[dict[str, Any]] = [unit, launcher, *wizard]
    folders = _release_folders(roots, release)
    if launcher["action"] != "REMOVE":
        for folder in folders:
            if folder["action"] == "REMOVE":
                folder.pop("folder")
                folder["action"], folder["reason"] = "KEEP", "kept: the launcher is not being removed by this reset, so nothing proves which release folders are no longer in use"
                folder["sha256"] = None
    entries.extend(folders)
    entries.extend(_backup_unit_entries(roots))
    if release is None:
        entries.append({"what": "the installed release folders", "path": str(roots["releases"]), "action": "KEEP", "sha256": None, "reason": release_note})
    root_entry: dict[str, Any] = {"what": "the controller data folder (database, configuration, repositories, Git data, worker results)", "path": str(roots["controller"]),
                                  "action": "KEEP", "sha256": None, "reason": "your data; kept (add --delete-data to be shown the command that deletes it; you run it yourself)"}
    if data != "keep":
        root_entry = _data_entry(env, roots, root_entry, data)
    elif delete_data:
        unsafe = delete_unsafe(env, roots)
        if unsafe:
            root_entry["reason"] = unsafe
        else:
            root_entry = _folder_entry(root_entry["what"], roots["controller"], "controller",
                                       "your data; reset never deletes it. After the reset it shows what the folder holds and a command you can run yourself. Repositories outside it and the setup evidence are not affected")
        root_entry["delete_data"] = True
    entries.append(root_entry)
    evidence: dict[str, Any] = {"what": "setup evidence (plans, journals, apply records)", "path": str(roots["state"] / "setup"), "action": "KEEP", "sha256": None,
                                "reason": "the record of what setup did; always kept"}
    if data == "set_aside" and root_entry["action"] == "SET_ASIDE":
        unsafe = _state_unsafe(env, roots)
        if unsafe:
            evidence["reason"] = f"the record of what setup did; kept where it is, not set aside: {unsafe}"
        else:
            info = os.lstat(roots["state"])
            evidence = {"what": "the setup state folder (setup evidence: plans, journals, apply records)", "path": str(roots["state"]), "action": "SET_ASIDE", "sha256": None,
                        "reason": "the record of what setup did; it is renamed <name>-removed_<date and time> beside itself (never deleted, never copied) right after your data folder, so the next install starts "
                                  "with an empty one and cannot clash with an old record. Nothing in it is changed",
                        "folder": "state", "data_mode": "set_aside", "device": info.st_dev, "inode": info.st_ino}
    entries.append(evidence)
    named = {entry["path"] for entry in entries}
    entries.extend(entry for entry in recorded_absent if entry["path"] not in named)     # a path already named keeps its own line (and its own decision)
    # Listings and commands are not part of the plan: they change whenever a running controller writes, and they are shown after the reset as a fresh snapshot.
    body: dict[str, Any] = {"version": VERSION, "delete_data": delete_data, "entries": entries}
    if data != "keep":
        body["data"] = data
    acts = root_entry["action"] in DATA_ACTIONS.values()
    state_acts = evidence["action"] == "SET_ASIDE"
    note = ((DATA_SET_ASIDE_NOTE if state_acts else DATA_SET_ASIDE_KEPT_STATE_NOTE) if data == "set_aside" else DATA_DELETE_MODE_NOTE) if acts else DATA_KEPT_NOTE if data != "keep" else DATA_DELETE_NOTE if delete_data else DATA_NOTE
    return {"entries": entries, "digest": _sha(_canonical(body)), "data_kept": note.format(controller=roots["controller"], evidence=roots["state"] / "setup", state=roots["state"]),
            "delete_data": delete_data, "data": data}


def _decide_wizard(path: Path) -> list[dict[str, Any]]:
    """The wizard's resume record and its digest note.  The record is removed only while its digest equals the one the wizard recorded when it wrote it;
    the note goes with it (after it).  A changed record, one without a recorded digest, or a note with no record beside it is kept."""
    kind, digest = look_path(path)
    record: dict[str, Any] = {"what": "the setup wizard's resume record", "path": str(path), "action": "KEEP", "sha256": digest}
    note_path = _note_path(path)
    note_kind, note_digest = look_path(note_path)
    note: dict[str, Any] = {"what": "the digest note beside the wizard's resume record", "path": str(note_path), "action": "KEEP", "sha256": note_digest}
    note_state, _recorded = _read_note(path)
    if kind == "missing":
        record["reason"] = "not there, nothing to remove"
    elif kind != "regular":
        record["reason"] = "it is not a plain file (a link or something else); kept"
    else:
        verdict, _ = _matches_note(path)
        if verdict == "match":
            record["action"], record["reason"] = "REMOVE", "a resume note the wizard wrote and that is unchanged since; the wizard starts fresh without it"
        elif verdict == "changed":
            record["reason"] = "changed since setup, kept"
        else:
            record["reason"] = "not written by this setup (no usable digest note shows the wizard wrote it), kept"
    if note_kind == "missing":
        note["reason"] = "not there, nothing to remove"
    elif note_kind != "regular" or note_state != "ok":
        note["reason"] = "it is not a plain file holding one digest; kept"
    elif record["action"] == "REMOVE":
        note["action"], note["reason"] = "REMOVE", "goes with the resume note it describes"
    elif kind == "missing":
        note["reason"] = "no resume record sits beside it, so nothing shows reset may remove it; kept"
    else:
        note["reason"] = "kept with the resume note it describes"
    return [record, note]


_FILE_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)


def _stat_at(dir_fd: int, name: str) -> os.stat_result:
    """The entry itself (never what a link points to), looked up in the held directory."""
    return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)


def _between_check_and_unlink(dir_fd: int, name: str) -> None:
    """No-op; the place where tests swap an entry after it was checked and before it is unlinked."""


def _changed(what: str) -> mc.ModelChangeRefusal:
    return _no("CHANGED", f"{what} changed after the plan was made, so it was not removed.", "Removing something you changed would lose your work.", "run --plan again and read it.")



def _same(info: os.stat_result, other: os.stat_result) -> bool:
    return (info.st_dev, info.st_ino) == (other.st_dev, other.st_ino)


def _unlink_leaf(parent: int, name: str, sha256: str | None, label: str, dev: int | None = None) -> None:
    """Remove the regular file ``name`` of the held directory ``parent`` only if its content digest is ``sha256`` (any content when None)."""
    try:
        fd = os.open(name, _FILE_FLAGS, dir_fd=parent)
    except OSError as exc:
        raise _changed(label) from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or (dev is not None and info.st_dev != dev):
            raise _changed(label)
        if sha256 is not None and rm.file_sha256(fd) != sha256:
            raise _changed(label)
        _between_check_and_unlink(parent, name)
        try:
            now = _stat_at(parent, name)
        except OSError as exc:
            raise _changed(label) from exc
        if not _same(info, now):
            raise _changed(label)
        os.unlink(name, dir_fd=parent)
    finally:
        os.close(fd)



def _unlink_if_unchanged(entry: dict[str, Any]) -> None:
    path = Path(entry["path"])
    try:
        parent = _open_absolute_dir(path.parent, create=False)
    except ConfigurationError as exc:
        raise _changed(str(path)) from exc
    try:
        _unlink_leaf(parent, path.name, entry["sha256"], str(path))
    finally:
        os.close(parent)



def _stop_service(env: Mapping[str, str], unit: dict[str, Any], runner: ServiceRunner, roots: dict[str, Path], service: list[dict[str, Any]],
                  problems: list[str], removed: list[str]) -> bool:
    """Stop and disable the service as two separate calls, then ask systemd whether it is inactive; only then remove the unit file.  True when the service is
    proven inactive and the unit file is gone; False (with the reason in ``problems``) otherwise, so the caller keeps everything that depends on the service."""
    path = unit["path"]
    found = shutil.which("systemctl", path=env.get("PATH"))
    if found is None:
        problems.append(f"{path} was kept because systemctl is not installed here, so the service could not be stopped first. Stop it yourself, then run reset again.")
        return False
    if look_path(Path(path)) != ("regular", unit["sha256"]):
        problems.append(f"{path} was kept because it changed after the plan was made, so the service was not stopped. Run reset --plan again and read it.")
        return False
    if systemd_view(env, roots, runner) != unit.get("systemd"):
        problems.append(f"{path} was kept because what systemd says about the service changed after the plan was made, so the service was not stopped. Run reset --plan again and read it.")
        return False
    results: dict[str, tuple[int, str]] = {}
    for step in ("stop", "disable", "is-active"):
        try:
            code, text = runner([found, "--user", step, UNIT_NAME], dict(env))
        except Exception as exc:    # a runner failure is a failed step, never a reason to go on removing things
            code, text = 1, str(exc)
        said = " ".join((text or "").split())[:200]
        results[step] = (code, said)
        service.append({"step": step, "command": _check_command(step), "exit_code": code, "said": said})
    inactive = results["is-active"][1] == "inactive"
    if results["stop"][0] != 0 or results["disable"][0] != 0 or not inactive:
        failed = [f"{step} {'worked' if results[step][0] == 0 else 'failed'}" for step in ("stop", "disable")]
        problems.append(f"{path} was kept, and so was the launcher, because the service is not proven stopped "
                        f"({failed[0]}, {failed[1]}, is-active said '{results['is-active'][1] or 'nothing'}'). Stop it with `{_check_command('stop')}`, "
                        f"check that `{_check_command('is-active')}` says inactive, then run reset again.")
        return False
    observed = f"stop {'worked' if results['stop'][0] == 0 else 'failed'}, disable {'worked' if results['disable'][0] == 0 else 'failed'}, is-active said '{results['is-active'][1]}'"
    try:
        _unlink_if_unchanged(unit)
    except mc.ModelChangeRefusal as exc:
        problems.append(str(exc))
        return False
    except (OSError, ConfigurationError) as exc:
        problems.append(f"{path} could not be removed ({exc}) after the service was stopped and disabled ({observed}). The service is stopped; the unit file is still there. "
                        "Fix the cause, then run `forgecommand setup reset --plan` again.")
        return False
    removed.append(path)
    try:
        reload_code, reload_text = runner([found, "--user", "daemon-reload"], dict(env))
    except Exception as exc:    # the reload failed to run; the unit file is already gone
        reload_code, reload_text = 1, str(exc)
    if reload_code != 0:
        problems.append(f"{path} was removed ({observed}), but the service manager did not reload ({' '.join((reload_text or '').split())[:200] or 'no answer'}). "
                        "Run `systemctl --user daemon-reload` yourself so it forgets the unit.")
    return True




def _view_unchanged(env: Mapping[str, str], roots: dict[str, Path], runner: ServiceRunner, unit: dict[str, Any]) -> bool:
    return systemd_view(env, roots, runner) == unit.get("systemd")


def _supersede(state: Path, plan: dict[str, Any], removed: list[str], problems: list[str]) -> None:
    """Record in each apply record's journal that this reset removed something it lists, so the same setup plan can be applied again.

    Only an apply record that validates, names a saved plan that lists the same path and digest, and lists a path this reset really removed gets an event.
    Nothing is edited or deleted; a journal that cannot be appended to is reported and the record keeps refusing a second apply."""
    if not removed:
        return
    reset_digest = plan.get("digest")
    if not isinstance(reset_digest, str) or not DIGEST.fullmatch(reset_digest):
        reset_digest = _sha(_canonical(plan))
    gone = set(removed)
    plans: dict[str, dict[str, str] | None] = {}
    done: set[str] = set()
    for payload in _apply_payloads(state):
        digest = payload["plan_digest"]
        if digest in done:
            continue
        if digest not in plans:
            plans[digest] = _saved_mutations(state, digest)
        planned = plans[digest]
        if planned is None:
            continue
        hit = sorted(item["path"] for item in payload["artifacts"]
                     if isinstance(item["path"], str) and item["path"] in gone and planned.get(item["path"]) == item["applied_sha256"])
        if not hit:
            continue
        done.add(digest)
        try:
            outcome = supersede_by_reset(state, digest, hit, reset_digest)
        except (ConfigurationError, OSError) as exc:
            outcome, why = "FAILED", str(exc)
        else:
            why = "it has no journal to add to"
        if outcome in {"FAILED", "NO_JOURNAL"}:
            problems.append(f"The setup record for plan {digest[:12]} could not be marked as removed ({why}), so applying that same plan again will still be refused. "
                            "The files reset removed stay removed; make a new plan to set up again.")


def _now() -> datetime.datetime:
    """The clock the set-aside name is made from (local time, to the second); tests replace it."""
    return datetime.datetime.now()


def _before_data_change(path: Path) -> None:
    """No-op; the place where tests act between the last check of the data folder and the rename or delete."""


def _set_aside_name(root: Path) -> Path:
    """``<slug(name)>-removed_YYYY-MM-DD_HH-MM-SS`` beside ``root`` (``_2`` ... when taken); only picks a free name, the caller renames without replacing (FC-NOFILE N1)."""
    return file_names.free_person_path(root.parent, file_names.set_aside_word(root.name), _now())


def _recheck_data(env: Mapping[str, str], roots: dict[str, Path], entry: dict[str, Any]) -> str:
    """Why the data folder may no longer be set aside or deleted (it differs from the plan), or the empty string.  ``os.lstat``; nothing is followed."""
    path = Path(entry["path"])
    if path != roots["controller"]:
        return "it is not the controller data folder of this machine"
    try:
        info = os.lstat(path)
    except OSError:
        return "it is no longer there"
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        return "it is now a link or not a folder, so it is not the folder the plan named"
    if (info.st_dev, info.st_ino) != (entry.get("device"), entry.get("inode")):
        return "it was replaced by a different folder after the plan was made"
    return delete_unsafe(env, roots)


def _service_not_running(env: Mapping[str, str], roots: dict[str, Path], runner: ServiceRunner, stopped_here: bool) -> str:
    """Why the service is not proven stopped, or the empty string.  Asks systemd now (read only): its active state must be inactive or failed, and unless this reset
    stopped and removed the unit itself, nothing may still be loaded for it."""
    view = systemd_view(env, roots, runner)
    if view["state"] != "ok":
        return _UNAVAILABLE[view["state"]]
    if view["ActiveState"] not in _NOT_RUNNING:
        return f"systemd says the service is '{view['ActiveState']}'"
    if not stopped_here and view["FragmentPath"]:
        return f"systemd still has the service loaded from {view['FragmentPath']}"
    return ""


def _apply_data(env: Mapping[str, str], roots: dict[str, Path], runner: ServiceRunner, plan: dict[str, Any], removed: list[str], problems: list[str],
                stopped_here: bool) -> dict[str, Any]:
    """The data step, last: set the controller data folder aside or delete it, only when the plan asked for it and every check still agrees.  Anything unproven
    keeps the folder, touches nothing, and says why in ``problems``.  Returns ``{"mode", "done", "set_aside_to", "delete_command"}``."""
    mode = plan.get("data", "keep")
    outcome: dict[str, Any] = {"mode": mode, "done": False, "set_aside_to": None, "delete_command": None}
    if mode == "keep":
        return outcome
    verb = "set aside" if mode == "set_aside" else "deleted"
    entry = next((item for item in plan["entries"] if item.get("data_mode") == mode and item.get("folder") == "controller"), None)
    root = roots["controller"]

    def kept(why: str) -> dict[str, Any]:
        problems.append(f"Your data folder {root} was kept, not {verb}: {why}. Nothing in it was touched. Fix the cause, then run the wizard (or `setup reset --plan`) again.")
        return outcome

    if entry is None or entry["action"] not in DATA_ACTIONS.values():
        reason = next((item["reason"] for item in plan["entries"] if item["path"] == str(root)), "the plan did not mark it")
        return kept(reason)
    left = [item["path"] for item in plan["entries"] if item["action"] == "REMOVE" and item["path"] not in removed]
    if problems or left:
        return kept("not everything the reset removes was removed, so the data step did not run")
    if any(look_path(roots[name])[0] != "missing" for name in ("launcher", "unit")):
        return kept("the launcher or the service unit is still there, so the service is not proven stopped")
    why = _service_not_running(env, roots, runner, stopped_here) or _recheck_data(env, roots, entry)
    if why:
        return kept(why)
    _before_data_change(root)
    if mode == "delete":
        foreign = _other_device(root)       # checked again here, after the last hook, because rmtree would delete the contents of a file system mounted inside
        if foreign:
            return kept("it could not be read completely, so delete cannot prove it stays on one file system" if foreign == "it could not be read completely"
                        else f"it holds another mounted file system at {foreign}, which delete never crosses")
        try:
            remove_tree(root)
        except OSError as exc:
            return kept(f"it could not be fully deleted ({exc}); some of it may already be gone")
        if os.path.lexists(root):
            return kept("it is still there after the delete")
        outcome["done"] = True
        return outcome
    try:
        target = _set_aside_name(root)
    except file_names.FileNameError as exc:
        return kept(str(exc))
    if os.path.lexists(target):
        return kept(f"{target} already exists (a set-aside from this same second?); wait a moment or rename that folder, then try again")
    try:
        os.rename(root, target)       # one rename inside the same parent folder: no copying, nothing deleted
    except OSError as exc:
        return kept(f"it could not be renamed to {target} ({exc})")
    try:
        moved = os.lstat(target)
    except OSError:
        moved = None
    if moved is None or (moved.st_dev, moved.st_ino) != (entry["device"], entry["inode"]) or os.path.lexists(root):
        problems.append(f"After the rename {target} or {root} is not as expected. Look at both before you continue; nothing was deleted.")
        return outcome
    outcome.update(done=True, set_aside_to=str(target), delete_command=f"rm -rf --one-file-system -- {shlex.quote(str(target))}")
    return outcome


def _apply_state(env: Mapping[str, str], roots: dict[str, Path], plan: dict[str, Any], data: dict[str, Any], problems: list[str]) -> dict[str, Any]:
    """The setup state root, after the controller data folder: renamed beside itself, only when the plan marked it SET_ASIDE, the data folder was set aside, and the same checks
    still agree with the plan (same device and inode, a real folder, not a link).  Anything unproven keeps it where it is and says why.  ``{"done", "set_aside_to"}``."""
    outcome: dict[str, Any] = {"done": False, "set_aside_to": None}
    entry = next((item for item in plan["entries"] if item.get("data_mode") == "set_aside" and item.get("folder") == "state"), None)
    if entry is None or entry["action"] != "SET_ASIDE":
        return outcome
    root = roots["state"]

    def kept(why: str) -> dict[str, Any]:
        problems.append(f"The setup evidence folder {root} was kept where it is, not set aside: {why}. Nothing in it was touched. A later setup may refuse to start until you move it aside "
                        f"yourself; run reset --plan again after fixing the cause.")
        return outcome

    if not data["done"]:
        return kept("your data folder was not set aside, so the evidence stays beside it")
    if entry["path"] != str(root):
        return kept("it is not the setup state folder of this machine")
    try:
        info = os.lstat(root)
    except OSError:
        return kept("it is no longer there")
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        return kept("it is now a link or not a folder, so it is not the folder the plan named")
    if (info.st_dev, info.st_ino) != (entry.get("device"), entry.get("inode")):
        return kept("it was replaced by a different folder after the plan was made")
    why = _state_unsafe(env, roots)
    if why:
        return kept(why)
    try:
        target = _set_aside_name(root)
    except file_names.FileNameError as exc:
        return kept(str(exc))
    if os.path.lexists(target):
        return kept(f"{target} already exists (a set-aside from this same second?); wait a moment or rename that folder, then try again")
    try:
        os.rename(root, target)
    except OSError as exc:
        return kept(f"it could not be renamed to {target} ({exc})")
    try:
        moved = os.lstat(target)
    except OSError:
        moved = None
    if moved is None or (moved.st_dev, moved.st_ino) != (entry["device"], entry["inode"]) or os.path.lexists(root):
        problems.append(f"After the rename {target} or {root} is not as expected. Look at both before you continue; nothing was deleted.")
        return outcome
    outcome.update(done=True, set_aside_to=str(target))
    return outcome


def apply(env: Mapping[str, str], plan: dict[str, Any], runner: ServiceRunner) -> dict[str, Any]:
    roots = setup_roots(env)
    removed: list[str] = []
    kept: list[dict[str, str]] = []
    problems: list[str] = []
    by_path = {entry["path"]: entry for entry in plan["entries"]}
    for entry in plan["entries"]:
        if entry["action"] != "REMOVE" and entry["action"] not in DATA_ACTIONS.values():      # the data step has its own lines in the result
            kept.append({"path": entry["path"], "reason": entry["reason"]})
    changed = _recorded_absent_changed(roots, plan)       # before the first change: a recorded path that appeared since the plan stops everything
    if changed:
        return {"removed": removed, "kept": kept, "problems": [changed], "service": [], "delete_by_hand": [],
                "kept_data": [{"what": "the controller data folder (configuration, Fleet, enrolled workers, repositories, results)", "path": str(roots["controller"])},
                              {"what": "the setup evidence", "path": str(roots["state"] / "setup")}],
                "data": {"mode": plan.get("data", "keep"), "done": False, "set_aside_to": None, "delete_command": None}, "state": {"done": False, "set_aside_to": None}}
    unit = by_path.get(str(roots["unit"]))
    launcher_path = str(roots["launcher"])
    unit_stays = look_path(roots["unit"])[0] != "missing" and (unit is None or unit["action"] != "REMOVE")   # the launcher runs from the unit; it stays with it
    blocked = False      # the service is not proven inactive: nothing it depends on (the launcher) is removed
    service: list[dict[str, Any]] = []
    _remove_backup_units(env, plan, runner, removed, problems, service)       # the backup timers run the launcher too: stopped and removed before it
    if unit is not None and unit["action"] == "REMOVE":
        blocked = not _stop_service(env, unit, runner, roots, service, problems, removed)
    elif unit is not None and "systemd" in unit and by_path.get(launcher_path, {}).get("action") == "REMOVE" and not unit_stays and not _view_unchanged(env, roots, runner, unit):
        blocked = True
        problems.append(f"{launcher_path} was kept because what systemd says about the service changed after the plan was made. Run reset --plan again and read it.")
    for entry in plan["entries"]:
        if entry["action"] != "REMOVE" or entry is unit or entry["sha256"] is None or "folder" in entry or "backup_unit" in entry:
            continue
        record_entry = by_path.get(str(roots["state"] / WIZARD_RECORD))
        if entry["path"] == str(_note_path(roots["state"] / WIZARD_RECORD)) and record_entry is not None and record_entry["action"] == "REMOVE" and record_entry["path"] not in removed:
            kept.append({"path": entry["path"], "reason": "kept because the resume note it describes was not removed; see problems"})
            continue
        if entry["path"] == launcher_path and blocked:
            if not any(item["path"] == launcher_path for item in kept):
                kept.append({"path": launcher_path, "reason": "kept because the background service was not proven stopped; see problems"})
            continue
        if entry["path"] == launcher_path and unit_stays:
            problems.append(f"{launcher_path} was kept because the background service unit file is still there and is not being removed; the launcher stays with it.")
            continue
        try:
            _unlink_if_unchanged(entry)
            removed.append(entry["path"])
        except (mc.ModelChangeRefusal, OSError, ConfigurationError) as exc:
            problems.append(f"{entry['path']} was not removed: {exc}")
    by_hand: list[dict[str, Any]] = []
    for entry in plan["entries"]:
        if "folder" not in entry or "data_mode" in entry:
            continue
        path = Path(entry["path"])
        is_release = entry["folder"] == "release"
        if blocked or unit_stays:
            problems.append(f"{path} was kept" if is_release else f"The command to delete {path} is not shown")
            problems[-1] += (f" because the background service was not proven stopped. Stop it with `{_check_command('stop')}`, "
                             f"check that `{_check_command('is-active')}` says inactive, then run reset --plan again.")
        elif is_release and launcher_path not in removed:
            problems.append(f"{path} was kept because the launcher that names it was not removed; see the other problems, then run reset --plan again.")
        elif is_release:
            _remove_release(roots, entry, removed, problems)
        else:
            unsafe = delete_unsafe(env, roots) if path == roots["controller"] else "it is not the controller data folder of this machine"
            if unsafe:
                problems.append(f"The command to delete {path} is not shown because that folder is no longer safe to name ({unsafe}). Run reset --plan again and read it.")
            else:
                by_hand.append(snapshot_entry(entry, path))
    _supersede(roots["state"], plan, removed, problems)
    stopped_here = unit is not None and unit["action"] == "REMOVE" and not blocked and unit["path"] in removed
    data = _apply_data(env, roots, runner, plan, removed, problems, stopped_here)
    state = _apply_state(env, roots, plan, data, problems)
    kept_data = [] if state["done"] else [{"what": "the setup evidence", "path": str(roots["state"] / "setup")}]
    if not data["done"]:
        kept_data.insert(0, {"what": "the controller data folder (configuration, Fleet, enrolled workers, repositories, results)", "path": str(roots["controller"])})
    return {"removed": removed, "kept": kept, "kept_data": kept_data, "problems": problems, "service": service, "delete_by_hand": by_hand, "data": data, "state": state}


# ------------------------------------------------------------------------------------------------ display only: gone rows, size and date, leftovers (issue 170)
# Nothing here is part of the plan or its digest; the plan is built first and these read it, or the disk, only to show it.
FACTS_CAP = 20000
UNRECORDED_PREFIX = "it has no INSTALLED record"
WORKER_STATE_MARKER = "worker.json"
WORKER_STATE_DEFAULT = Path(".local") / "state" / "forgecommand-worker"


def is_recorded_gone(entry: Mapping[str, Any]) -> bool:
    """A plan row (``recorded_elsewhere`` set) or a result row (path and reason only) for a path an older setup record names that is already gone."""
    return entry.get("reason") == RECORDED_ABSENT_REASON and entry.get("recorded_elsewhere", True) is True


def gone_line(count: int, hint: str) -> str:
    """The one line that stands for ``count`` recorded-absent rows."""
    paths = "path that an older setup record names is" if count == 1 else "paths that an older setup record names are"
    return f"{count} {paths} already gone, so there is nothing to remove there. {hint}"


def folder_facts(path: str | Path) -> dict[str, Any]:
    """``{"size", "newest", "capped"}`` for what lies under ``path``: bytes of plain files, the newest modified time (seconds), and whether the walk stopped at ``FACTS_CAP`` entries.
    Never follows a link, never enters another device.  ``size`` is None when the path cannot be read at all."""
    try:
        top = os.lstat(path)
    except OSError:
        return {"size": None, "newest": None, "capped": False}
    size, newest, seen, capped = 0, top.st_mtime, 0, False
    stack = [str(path)] if stat.S_ISDIR(top.st_mode) else []
    while stack and not capped:
        here = stack.pop()
        try:
            with os.scandir(here) as scan:
                entries = list(scan)
        except OSError:
            continue
        for entry in entries:
            if seen >= FACTS_CAP:
                capped = True
                break
            seen += 1
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if info.st_dev != top.st_dev:
                continue
            newest = max(newest, info.st_mtime)
            if stat.S_ISREG(info.st_mode):
                size += info.st_size
            elif stat.S_ISDIR(info.st_mode):
                stack.append(entry.path)
    return {"size": size, "newest": newest, "capped": capped}


def size_words(count: int) -> str:
    if count < 1000:
        return f"{count} bytes"
    value = float(count)
    for unit in ("KB", "MB", "GB", "TB"):
        value /= 1000
        if value < 1000 or unit == "TB":
            return f"{value:.1f} {unit}"
    return f"{count} bytes"


def facts_line(path: str | Path) -> str:
    """``3.4 MB, newest change 2026-12-01`` (with ``at least`` in front of the size when the walk was capped), or why nothing can be said."""
    facts = folder_facts(path)
    if facts["size"] is None:
        return "its size and date could not be read"
    day = datetime.date.fromtimestamp(facts["newest"]).isoformat()
    return f"{'at least ' if facts['capped'] else ''}{size_words(facts['size'])}, newest change {day}"


UNRECORDED_ADVICE = ("reset cannot prove this is an install folder, so it keeps it. If the date is old and you do not recognize it, it is most likely left from an install that did not finish. "
                     "Look inside, and if it is not yours to keep, delete it yourself.")
EVIDENCE_ADVICE = ("this is only a record of what setup did, and nothing needs it to run. Keep it if you may want to read what setup did; otherwise you can delete it when you are done.")


def annotation_lines(entry: Mapping[str, Any]) -> list[str]:
    """Extra display lines (size, newest date, a plain recommendation) for a KEEP release folder with no INSTALLED record and for the setup evidence folder; else nothing."""
    path = entry.get("path")
    reason = str(entry.get("reason") or "")
    what = str(entry.get("what") or "")
    if entry.get("action") != "KEEP" or not isinstance(path, str):
        return []
    if reason.startswith(UNRECORDED_PREFIX):
        advice = UNRECORDED_ADVICE
    elif what.startswith("setup evidence"):
        advice = EVIDENCE_ADVICE
    else:
        return []
    if not os.path.lexists(path):
        return []
    return [f"size:   {facts_line(path)}", f"advice: {advice}"]


def leftover_refusal(path: Path, protected: list[Path]) -> str:
    """Why the product's own leftover folder ``path`` may not be removed now, or the empty string.  ``remove_tree`` does not look at other devices, so this does."""
    try:
        info = os.lstat(path)
    except OSError:
        return "it is not there any more"
    if stat.S_ISLNK(info.st_mode):
        return "it is a symbolic link, which is never followed or removed here"
    if not stat.S_ISDIR(info.st_mode):
        return "it is not a folder"
    if info.st_uid != os.getuid():
        return "you do not own it"
    try:
        if os.lstat(path.parent).st_dev != info.st_dev:
            return "it is on another file system than the folder it sits in"
    except OSError:
        return "the folder it sits in could not be read"
    real = Path(os.path.realpath(path))
    for guarded in protected:
        for inner, outer in ((guarded, path), (Path(os.path.realpath(guarded)), real)):
            if inner == outer or outer in inner.parents:
                return f"it holds {guarded}, which this step never removes"
    hazard = _folder_hazard(path)
    if hazard:
        return hazard
    other = _other_device(path)
    if other:
        return f"it holds a mount point or an entry on another device ({other})"
    return ""


def remove_leftover(path: Path, protected: list[Path]) -> str:
    """Remove one leftover folder after the checks.  The empty string when it is gone, else the plain reason it was kept."""
    why = leftover_refusal(path, protected)
    if why:
        return why
    try:
        remove_tree(path)
    except OSError as exc:
        return f"it could not be removed ({exc.strerror or type(exc).__name__})"
    return ""


def remove_leftover_file(path: Path) -> str:
    """Remove one file the product wrote, after the checks.  The empty string when it is gone, else the plain reason it was kept.  A link is never followed."""
    try:
        info = os.lstat(path)
    except OSError:
        return "it is not there any more"
    if not stat.S_ISREG(info.st_mode):
        return "it is not a plain file"
    if info.st_uid != os.getuid():
        return "you do not own it"
    try:
        os.unlink(path)
    except OSError as exc:
        return f"it could not be removed ({exc.strerror or type(exc).__name__})"
    return ""


def remove_empty_leftover(path: Path) -> str:
    """Remove one folder only when nothing is in it.  The empty string when it is gone, else the plain reason it was kept."""
    try:
        info = os.lstat(path)
    except OSError:
        return "it is not there any more"
    if not stat.S_ISDIR(info.st_mode):
        return "it is not a folder"
    if info.st_uid != os.getuid():
        return "you do not own it"
    try:
        os.rmdir(path)
    except OSError:
        return "something is still in it"
    return ""


def add_parser(setup_sub: Any) -> None:
    reset = setup_sub.add_parser("reset", help="undo what install and setup wrote on this machine (service, launcher, wizard note, release folders); data is kept",
                                 description="Stops the background service and removes only setup's own small files that are unchanged (the service unit, the launcher, the wizard's resume note). "
                                             "It also removes the program's release folders (each one that holds an INSTALLED record and is provably safe), bound to the plan digest. "
                                             "It never deletes a data folder: your data is kept and named by path; add --delete-data to also be shown the command for the controller data folder. "
                                             "Run with --plan first, read it, then run it again with --confirm and the digest it printed.")
    choice = reset.add_mutually_exclusive_group(required=True)
    choice.add_argument("--plan", action="store_true", help="show what would be removed and kept, and the digest that confirms it; nothing changes")
    choice.add_argument("--confirm", metavar="DIGEST", help="remove what the plan showed; refused if anything differs from the plan")
    reset.add_argument("--verbose", action="store_true", help="list every path an older setup record names that is already gone (plain output otherwise counts them in one line; --json always lists them)")
    reset.add_argument("--delete-data", action="store_true", help="also show (never run) the command that deletes the controller data folder, after listing what it holds")


def hand_lines(by_hand: list[dict[str, Any]]) -> list[str]:
    return [f"Snapshot taken now, {CHECK_LABEL}. To delete {item['what']} yourself (this cannot be undone; it holds: {'; '.join(item['holds'])}), run: {item['command']}" for item in by_hand]


def run(args: argparse.Namespace, runner: ServiceRunner | None = None, env: Mapping[str, str] | None = None) -> int:
    from . import cli
    env = dict(os.environ if env is None else env)
    delete_data = bool(getattr(args, "delete_data", False))
    runner = runner or run_systemctl
    plan = build_plan(env, delete_data, runner)
    if not args.confirm:
        command = f'forgecommand setup reset --confirm {plan["digest"]}' + (" --delete-data" if delete_data else "")
        gone = [entry["path"] for entry in plan["entries"] if entry.get("recorded_elsewhere")]
        verbose = bool(getattr(args, "verbose", False))
        listed = verbose or cli.json_output()       # plain output counts the gone paths in one line unless --verbose; --json always lists them
        gone_next = ([f"An older setup record names paths outside the default locations; each is {RECORDED_ABSENT_REASON} (reset checks again before it changes anything): " + "; ".join(gone)]
                     if listed else [gone_line(len(gone), "Reset checks again before it changes anything; add --verbose to list them.")]) if gone else []
        cli.emit({"status": "PLAN", "entries": plan["entries"], "digest": plan["digest"], "data": plan["data_kept"], **({"verbose": True} if verbose else {}),
                  "next": [f"Nothing was changed. To remove what is marked REMOVE run: {command}",
                           "Release folders marked REMOVE are deleted by the reset. Data folders are only named; after the reset runs, a fresh listing and the delete command for the data folder are shown with --delete-data.",
                           *gone_next]})
        return cli.EXIT_CONFIRMATION_REQUIRED
    confirm = args.confirm.strip().lower()
    if not DIGEST.fullmatch(confirm):
        raise _no("DIGEST", "--confirm needs the 64-character digest that --plan printed.", "It binds the removal to what you read.", "run the same command with --plan and copy the digest.")
    if confirm != plan["digest"]:
        raise _no("PLAN_STALE", "That digest is not the current plan's digest.", "Something on this machine differs from what the plan described.", "run `forgecommand setup reset --plan` again and read it.")
    result = apply(env, plan, runner)
    status = "RESET" if not result["problems"] else "RESET_PARTIAL"
    left = [entry["path"] for entry in plan["entries"] if entry["action"] == "REMOVE" and entry["path"] not in result["removed"]]
    roots = setup_roots(env)
    settled = {str(roots["controller"]), str(roots["state"] / "setup")}        # the data and the evidence are always kept, and named in the data line
    left_in_place = [f"Left in place: {item['path']} ({item['reason']}). Remove it yourself if you want it gone." for item in result["kept"]
                     if item["path"] not in settled and not item["reason"].startswith("not there") and item["reason"] != RECORDED_ABSENT_REASON]
    if result["problems"]:
        follow = ["Some items were not removed; see problems, fix the cause, then run reset --plan again."]
    else:
        follow = left_in_place + (["Reset has removed what it removes. The data folder is still there until you delete it."] if result["delete_by_hand"] else [])
        follow = follow or ["Nothing else needs to be done."]
    cli.emit({"status": status, **result, "left_to_remove": left, "data": plan["data_kept"], **({"verbose": True} if getattr(args, "verbose", False) else {}),
              "next": follow + hand_lines(result["delete_by_hand"])})
    return cli.EXIT_OK if not result["problems"] else cli.EXIT_REFUSED
