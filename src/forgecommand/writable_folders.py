"""Writable folders (FC-37.13a): the administrator-set list of folders where a person may later receive an approved result.

This slice holds only the list and the rule that judges a typed path against it.  Nothing is imported, copied or written, and no request or step changes: the list is read, shown and checked, nothing more.

* **The list comes from the host.**  ``controller.json`` key ``writable_folders`` (absent or ``[]`` means none).  Each entry is ``{"path": "/srv/example/ana", "account": "<account id>"}``, one person per
  entry; ``"account": null`` means the workstation only.  It is read when the controller starts (``load``) with the rules of the readable roots (``directory_grants.validate_root_path``: an existing
  directory reached without a link, never ``/``, a system directory, or the controller or workspace roots) and two more: no folder name starts with ``.``, and no two entries are equal or one inside
  another.  It is never set from the web page, a settings import or an agent.
* **Who may use a folder (``check``).**  A typed path must be an entry or lie below one, that entry must name this account, and the path is opened one component at a time without following any link.
  The workstation may use any entry.  An administrator is not exempt: being one does not make another person's folder theirs.  A path under someone else's entry gets the same words as a path under no
  entry, so a refusal never says that another person has a folder.  A name that starts with ``.`` is refused anywhere in the typed path, and so is a ``.git`` that is a file (a linked worktree or a
  submodule) at the typed path; a ``.git`` directory is allowed there (the import, not this check, says whether it can be imported yet).  FC-37.13b: a ``.git`` of any kind in any folder *above* the
  typed path, up to ``/``, refuses it, and so does an error other than "not found" while looking for it.

This module touches no model, provider or product and writes nothing.
"""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

from . import directory_grants as dg
from .directory_grants import Checked, DirectoryGrantError

KEY = "writable_folders"
MAX_FOLDERS = 64
MAX_ACCOUNT = 80
ENTRY_KEYS = frozenset({"path", "account"})
WORDS = dg.RootWords("/srv/example/ana", "where the controller could write over any file on this machine", "where the controller must never write", "so the controller could write over its own files, other projects or credentials")

NO_FOLDER = ("{path} is not in a folder that has been set aside for you to receive work in, so it was refused. Nothing was requested. Folders for this are chosen by an administrator on the host "
             "(writable_folders in controller.json), so ask an administrator if you need one.")
HIDDEN = "{path} has a name that starts with a dot ({part}), so it was refused: such names often hold settings or secrets. Give the path of an ordinary folder. Nothing was requested."
GIT_FILE = ("{path} holds a .git file, which means it is a linked working copy or a submodule whose history lives somewhere else, so it was refused. Give the main folder of the repository instead, "
            "or a folder that is not a Git working copy. Nothing was requested.")
INSIDE_REPOSITORY = ("{path} is inside {above}, which is a Git repository (it holds a .git), so it was refused. Writing there would move a repository's working files without Git. "
                     "Give a folder that is not inside a repository. Nothing was requested.")
UNREADABLE = "{path} cannot be looked inside by the controller, so whether it is a Git working copy is not known and it was refused. Check the folder's permissions. Nothing was requested."
BLOCKED = "Your account cannot use this folder right now, so it was refused. Nothing was requested. Ask an administrator."


class WritableFolderError(DirectoryGrantError):
    """A writable folder or a typed path was refused; the text says what failed, why it matters and what to do."""


@dataclass(frozen=True)
class WritableFolder:
    """One entry of the list: the folder and the one account that may use it (``None``: the workstation only)."""
    path: str
    account: str | None

    def to_fact(self) -> dict[str, Any]:
        return {"path": self.path, "account": self.account}


def _label(index: int) -> str:
    return f"controller config {KEY}[{index}]"


def _hidden_part(path: str) -> str | None:
    return next((part for part in dg.components(path) if part.startswith(".")), None)


# ====================================================================================================== the list (controller.json)
def load(value: Any, *, protected: Sequence[tuple[str, str, bool]]) -> tuple[WritableFolder, ...]:
    """``writable_folders`` from controller.json: absent or empty means none.  Raises ``WritableFolderError`` naming the key and the entry at fault.  ``protected`` is the same list ``load_roots`` takes."""
    if value is None:
        return ()
    if not isinstance(value, list):
        raise WritableFolderError(f'controller config {KEY} must be a list of entries such as {{"path": "/srv/example/ana", "account": "<account id>"}}, or [] for none.')
    if len(value) > MAX_FOLDERS:
        raise WritableFolderError(f"controller config {KEY} lists more than {MAX_FOLDERS} folders. Keep only the folders people really need.")
    guarded = dg.guard_list(protected)
    found: list[tuple[WritableFolder, tuple[str, ...]]] = []
    for index, entry in enumerate(value):
        label = _label(index)
        if not isinstance(entry, dict):
            raise WritableFolderError(f'{label} must be an entry such as {{"path": "/srv/example/ana", "account": "<account id>"}}. {dg.REPAIR_NEXT}')
        unknown = sorted(str(key) for key in entry if key not in ENTRY_KEYS)
        if unknown:
            raise WritableFolderError(f"{label} has {', '.join(unknown)}, which is not a setting of an entry (only path and account are). {dg.REPAIR_NEXT}")
        if "path" not in entry or "account" not in entry:
            raise WritableFolderError(f'{label} needs both "path" and "account" (the account id, or null for the workstation only). {dg.REPAIR_NEXT}')
        account = entry["account"]
        if account is not None and (not isinstance(account, str) or not account.strip() or len(account) > MAX_ACCOUNT or any(not char.isprintable() for char in account)):
            raise WritableFolderError(f'{label} account must be the account id as text, or null for the workstation only. {dg.REPAIR_NEXT}')
        path = entry["path"]
        if isinstance(path, str):
            try:
                hidden = _hidden_part(path)
            except DirectoryGrantError:
                hidden = None                        # (a path that is not plain is refused with its own words below)
            if hidden is not None:
                raise WritableFolderError(f"{label} ({path!r}) has a folder name that starts with a dot ({hidden}), which often holds settings or secrets. Name an ordinary folder. {dg.REPAIR_NEXT}")
        try:
            parts = dg.validate_root_path(path, label, guarded, WORDS)
        except DirectoryGrantError as exc:
            raise WritableFolderError(str(exc)) from None
        for other, other_parts in found:
            if dg.related(parts, other_parts):
                words = "is listed twice" if parts == other_parts else f"lies above or below {other.path!r}"
                raise WritableFolderError(f"{label} ({path!r}) {words}. Folders must not overlap, so that each one belongs to one person. List each folder once, apart from the others.")
        found.append((WritableFolder(path, account), parts))
    return tuple(item for item, _ in found)


def for_account(folders: Iterable[WritableFolder], account_id: str | None) -> tuple[WritableFolder, ...]:
    """The entries that name this account (none for ``None``: a person without an account has no folder)."""
    return () if account_id is None else tuple(item for item in folders if item.account == account_id)


# ====================================================================================================== a typed path
def viewer_account(viewer: Any) -> str | None:
    """The account id of a viewer (``request_authority.Viewer``) who may use folders as a person, or raise when the account cannot (disabled).  ``None`` for the workstation and for a device with no account."""
    account = getattr(viewer, "account", None)
    if getattr(viewer, "is_local", False) or not isinstance(account, Mapping):
        return None
    if account.get("state") != "active":
        raise WritableFolderError(BLOCKED)
    value = account.get("account_id")
    return value if isinstance(value, str) and value else None


def listed_for(path: Any, folders: Sequence[WritableFolder], viewer: Any) -> WritableFolder | None:
    """The entry that lets this viewer use ``path`` (the entry is the path or lies above it and names the viewer's account; the workstation may use any entry), or ``None``.  Pure: it opens nothing on disk.
    Raises ``WritableFolderError`` for an account that cannot use folders (disabled) and ``DirectoryGrantError`` for a path that is not plain."""
    parts = dg.components(path)
    account_id = viewer_account(viewer)
    local = bool(getattr(viewer, "is_local", False))
    return next((item for item in folders if dg.inside(parts, dg.components(item.path)) and (local or (account_id is not None and item.account == account_id))), None)


def check(path: Any, folders: Sequence[WritableFolder], viewer: Any) -> tuple[WritableFolder, Checked]:
    """Rule 2, with every refusal a ``WritableFolderError`` (see ``_check``)."""
    try:
        return _check(path, folders, viewer)
    except WritableFolderError:
        raise
    except DirectoryGrantError as exc:
        raise WritableFolderError(str(exc)) from None


def _check(path: Any, folders: Sequence[WritableFolder], viewer: Any) -> tuple[WritableFolder, Checked]:
    """Rule 2: whether this viewer may use the typed ``path`` now.  It must be plain, have no name that starts with a dot, be an entry or below one, the entry must name this viewer's account (the workstation
    may use any entry; an administrator is not exempt), be reachable without any link, and not hold a ``.git`` file.  Returns the entry and the path as opened (``Checked.root`` is the entry's path).  Raises
    ``WritableFolderError``; a path under another person's entry is refused with the words of a path under no entry."""
    parts = dg.components(path)
    hidden = next((part for part in parts if part.startswith(".")), None)
    if hidden is not None:
        raise WritableFolderError(HIDDEN.format(path=path, part=hidden))
    entry = listed_for(path, folders, viewer)
    if entry is None:
        raise WritableFolderError(NO_FOLDER.format(path=path))
    root_descriptor = dg.open_directory(entry.path)         # (the entry is judged again: a link swapped in for it, or a folder that is gone, refuses every path under it)
    os.close(root_descriptor)
    descriptor = dg.open_directory(path)
    try:
        try:
            details = os.lstat(".git", dir_fd=descriptor)
        except FileNotFoundError:
            details = None
        except OSError:
            raise WritableFolderError(UNREADABLE.format(path=path)) from None
        if details is not None and not stat.S_ISDIR(details.st_mode):
            raise WritableFolderError(GIT_FILE.format(path=path))
        dev, ino = dg.identity_of(descriptor)
    finally:
        os.close(descriptor)
    _refuse_above(path, parts)
    return entry, Checked(path, entry.path, dev, ino)


def _refuse_above(path: str, parts: Sequence[str]) -> None:
    """A ``.git`` of any kind in a folder above the typed path (``/`` included) refuses it, naming that folder; any error but not-found while looking refuses with ``UNREADABLE``."""
    for depth in range(len(parts)):                      # (the typed path itself is not above itself: its own .git is judged by the caller)
        above = "/" + "/".join(parts[:depth])
        try:
            descriptor = dg.open_directory(above)
        except DirectoryGrantError:
            raise WritableFolderError(UNREADABLE.format(path=above)) from None
        try:
            os.lstat(".git", dir_fd=descriptor)
        except FileNotFoundError:
            continue
        except OSError:
            raise WritableFolderError(UNREADABLE.format(path=above)) from None
        finally:
            os.close(descriptor)
        raise WritableFolderError(INSIDE_REPOSITORY.format(path=path, above=above))
