"""FC-M2P2-PX1h-2b-ii: ``project.add``, the folder source for an EXISTING Git checkout inside an approved location (contract H1, H3, H4, H7, F1, F2, F3, F7, F1r2/F2r2, F5r2/F6r2).

Who.  An active account of role operator or admin, signed in on a human SESSION (not a device token, not automation, not a read-only session, not the emergency administrator, not the workstation:
the workstation keeps ``forgecommand repo add``).  No step-up.  The plan, and again the confirm, judge this from durable account facts.

The plan (``build_plan``) uses no Git and does not read the folder in the controller: ``project_discovery.discover`` reads it in a killable child.  Order of checks (a refusal before the confirm
writes nothing at all): the account (exists, active, operator or admin, daily limit) -> the approved location whose entry allows the account (F2) -> the path rules of ``repo_register.check_live_path``
(D5) and strictly inside the location -> ``discover`` -> every remote's canonical host in ``project_git_hosts`` and the credential profile that host allows (F1; nothing is digested or audited before this) ->
the plan.  A checkout with no remote becomes a local-only entry (the ``new_projects.registry_entry`` form).

The digest is ``repo_register.build``'s own shape with two additions: the discovery's binding (identities, configuration hash, HEAD, remotes) and a ``source_authority`` block (the location entry, the
matched host entries, the profile, the size cap and the account id).  The confirm re-plans under the controller's registry lock from the LIVE settings and the account as it is now (F1r2/F2r2), so a
revoked location, a removed host or profile, a lowered cap or a disabled account refuses the add with nothing written.  Journal: ``project_adds`` ``started`` before the registry write, ``done`` (owner
row, ``PROJECT_ADDED`` audit) after it, ``abandoned`` when the write fails; all inside that lock (``Controller.add_planned_repository(..., journal=...)``).

Limits.  At most 20 adds per account per rolling day (administrators are not limited) counted from the journal, and 60 plan requests per account per rolling hour (in memory).
"""
from __future__ import annotations

import contextlib
import os
import re
import shlex
import stat
import time
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

from . import accounts as acc
from . import policy_store, project_adds, project_init
from . import project_discovery as pd
from . import project_sources as ps
from . import repo_register as rr
from .checkout_layout import redact_remote
from .errors import ConductorError
from .model_change import ModelChangeRefusal
from .repositories import SUPPORTED_PROVIDERS, plain_main_branch

INTENT = "project.add"
SCOPE = "work:submit"
MAX_ADDS_PER_DAY = 20
MAX_PLANS_PER_HOUR = 60
PARAMS = {"path", "credential_profile", "plan_digest", "init", "include_secret", "setup", "cloud_wish"}
MAX_CLOUD_WISH = 300
MAX_FAILED_INITS_PER_DAY = 10
MAX_INCLUDE_SECRET = 500
H5_QUESTION = "This project doesn't have a Git repository yet. Would you like ForgeCommand to set it up for you, or would you rather set it up yourself?"
LOCAL_ONLY_REMOTE = "LOCAL_ONLY_PENDING_REVIEW"
ASK_ADMIN = "ask an administrator to set it up in Admin > Settings"
_SCP = re.compile(r"^(?:[^@/:\s]+@)?([^:/\s]+):(?!//).+$")
_PATH_LIMIT = 4096

# Test seams (deterministic tests only).
CLOCK: Callable[[], float] = time.time      # (wall clock: the count is kept in the database and must mean the same after a restart)


def _no(code: str, what: str, why: str, nxt: str) -> ModelChangeRefusal:
    return rr._no(code, what, why, nxt)


def _say(exc: BaseException) -> str:
    code = getattr(exc, "code", None)
    return f"{code}: {exc}" if code else str(exc)


# ================================================================================================= who may send it (H1)
def principal_refusal(principal: Any, viewer: Any) -> str | None:
    """The plain reason this principal may not add a project, or ``None``.  ``viewer`` is the request authority's view of the principal (built from durable account facts, never cached)."""
    from .intents import LOCAL_AUTH_METHODS
    if principal is None:
        return "UNKNOWN: Who is asking could not be determined, so nothing was read. Nothing was changed."
    if getattr(principal, "auth_method", None) == "emergency":
        return ("EMERGENCY: The emergency administrator makes admin changes only and cannot add a project, because the controller would read a folder on its own disk. "
                "Sign in as an administrator or operator account and add it there. Nothing was changed.")
    if getattr(principal, "auth_method", None) in LOCAL_AUTH_METHODS:
        return ("WORKSTATION: Adding a project from the workstation is done with the command line, which has no approved-location limit. "
                "Run forgecommand repo add with the checkout's full path. Nothing was changed.")
    if not getattr(principal, "is_human", False):
        return ("AUTOMATION: An automation token cannot add a project, because a new project widens what work can change and the controller reads a folder to do it. "
                "A person adds it, signed in to their own account. Nothing was changed.")
    if getattr(principal, "via", None) != "session":
        return ("DEVICE_TOKEN: A device token (a dashboard-action token) cannot add a project; a person adds one from a signed-in session, because the controller reads a folder to do it. "
                "Sign in with your account and add it there. Nothing was changed.")
    if SCOPE not in getattr(principal, "scopes", frozenset()):
        return ("READ_ONLY: This sign-in is limited to reading, so it cannot add a project. Ask an administrator to lift the read-only limit on this device, or sign in on another. Nothing was changed.")
    account = getattr(viewer, "account", None)
    if account is None:
        return ("NO_ACCOUNT: This sign-in does not belong to a person's account, so it cannot add a project. An administrator can attach it to an account. Nothing was changed.")
    if account["state"] != "active":
        return "ACCOUNT_DISABLED: This account is disabled, so it cannot add a project. Ask an administrator to turn it back on. Nothing was changed."
    if account["role"] not in acc.ROLES:
        return "ROLE: Only an operator or an administrator account can add a project. Ask an administrator to change your role. Nothing was changed."
    return None


# ================================================================================================= limits (H4, F5)
def plan_requests_left(db: Any, account_id: str, *, connection: Any | None = None) -> bool:
    """Count one plan request for the account in the database (F5r15); False (nothing counted) when it already made 60 in the last hour.  The count survives a restart and is shared by every process on
    the database.  The same write transaction first deletes every row older than an hour, so the table stays bounded.  ``connection`` is the write transaction the caller already holds (the intent's
    precondition runs inside one; a second connection would wait on it): the count joins that transaction instead of opening its own."""
    now = float(CLOCK())

    def count(connection: Any) -> bool:
        connection.execute("DELETE FROM project_add_plan_reads WHERE read_at<=?", (now - 3600.0,))
        used = int(connection.execute("SELECT COUNT(*) FROM project_add_plan_reads WHERE account_id=? AND read_at>?", (account_id, now - 3600.0)).fetchone()[0])
        if used >= MAX_PLANS_PER_HOUR:
            return False
        connection.execute("INSERT INTO project_add_plan_reads(account_id,read_at) VALUES(?,?)", (account_id, now))
        return True
    if connection is not None:
        return count(connection)
    with db.transaction() as own:
        return count(own)


def reset_plan_counters(db: Any | None = None) -> None:
    """Forget every counted plan read (tests; with no database there is nothing to forget)."""
    if db is not None:
        with db.transaction() as connection:
            connection.execute("DELETE FROM project_add_plan_reads")


def adds_today(db: Any, account_id: str, *, exclude: str | None = None) -> int:
    """Adds the account started in the last day; ``exclude`` leaves out the add that is being confirmed now (its own journal row)."""
    cutoff = (datetime.now(UTC) - timedelta(days=1)).isoformat(timespec="seconds")
    rows = db.query("SELECT COUNT(*) FROM project_adds WHERE account_id=? AND started_at>=? AND add_id IS NOT ?", (account_id, cutoff, exclude))
    return int(rows[0][0])


def failed_inits_today(db: Any, account_id: str) -> int:
    """Set-ups of Git that ended abandoned for the account in the last rolling day (F5; administrators are counted too)."""
    cutoff = (datetime.now(UTC) - timedelta(days=1)).isoformat(timespec="seconds")
    rows = db.query("SELECT COUNT(*) FROM project_adds WHERE account_id=? AND source_kind='init' AND state='abandoned' AND updated_at>=?", (account_id, cutoff))
    return int(rows[0][0])


# ================================================================================================= the plan
def canonical_remote(url: str) -> tuple[str, str, int] | None:
    """The canonical (scheme, host, port) of a remote address read from a checkout, or None when it does not have one (so it can never match an approved host)."""
    text = url.strip()
    try:
        if "://" in text:
            parts = urlsplit(text)
            return ps.canonical_host(parts.scheme, parts.hostname or "", parts.port)
        match = _SCP.fullmatch(text)
        if match:
            return ps.canonical_host("ssh", match.group(1), None)
    except (ps.ProjectSourceError, ValueError):
        return None
    return None


def _account_facts(db: Any, account_id: str, settings: Any, exclude: str | None = None) -> dict[str, Any]:
    """The account as it is now (F2r2): it exists, is active, holds a role that may add, and has not reached the daily limit.  A refusal otherwise."""
    account = acc.account_by_id(db, account_id)
    if account is None:
        raise _no("ACCOUNT", "This account no longer exists.", "Only an existing account can add a project.", "sign in with another account, or ask an administrator.")
    if account["state"] != "active":
        raise _no("ACCOUNT", "This account is disabled.", "A disabled account does nothing.", "ask an administrator to turn it back on.")
    if account["role"] not in acc.ROLES:
        raise _no("ACCOUNT", "This account is not an operator or an administrator.", "Only they can add a project.", "ask an administrator to change your role.")
    if account["role"] != "admin" and adds_today(db, account_id, exclude=exclude) >= MAX_ADDS_PER_DAY:
        raise _no("DAILY_LIMIT", f"You have already added {MAX_ADDS_PER_DAY} projects in the last day.", "The limit keeps one account from filling the controller's disk and list of projects.",
                  "try again tomorrow, or ask an administrator to add the project.")
    return account


def _location(settings: Any, account_id: str, raw: str) -> tuple[Any, list[str]]:
    """The approved location the path lies strictly inside and whose entry allows the account (F2), and the folder's names below it.  Refusals say nothing about other locations."""
    roots = tuple(settings.project_roots)
    if not roots:
        raise _no("NO_LOCATION", "No folder location has been approved for adding projects.", "ForgeCommand reads only inside a folder an administrator approved, and none is.", ASK_ADMIN + " (a folder such as /srv/projects).")
    normal = os.path.normpath(raw)
    inside = sorted((root for root in roots if normal.startswith(root.path.rstrip("/") + "/")), key=lambda root: len(root.path), reverse=True)
    if not inside:
        if any(normal == root.path for root in roots):
            raise _no("PATH_NOT_ALLOWED", "That is the approved location itself, not a folder inside it.", "A project is one folder below the approved location.", "choose the folder of one project inside it.")
        raise _no("PATH_NOT_ALLOWED", "That folder is not inside a folder that has been approved for adding projects.", "ForgeCommand never reads a folder outside the locations an administrator approved.",
                  "choose a folder inside an approved location, or " + ASK_ADMIN + ".")
    for root in inside:
        if root.allowed == ps.EVERYONE or account_id in root.allowed:
            return root, [part for part in normal[len(root.path.rstrip("/")) + 1:].split("/") if part]
    raise _no("NOT_ALLOWED_HERE", "Your account may not add projects from that location.", "An administrator limited it to some accounts, and yours is not one of them.", ASK_ADMIN + ", or choose a location you may use.")


def _remote_authority(settings: Any, remotes: Mapping[str, list[str]], profile: str) -> list[dict[str, Any]]:
    """F1: every remote address (url and pushurl of every remote) must match an approved host and the credential profile must be one it allows.  The matched host entries, for the digest."""
    hosts = {host.key: host for host in settings.project_git_hosts}
    matched: dict[tuple[str, str, int], Any] = {}
    for name in sorted(remotes):
        for url in remotes[name]:
            key = canonical_remote(url)
            host = hosts.get(key) if key is not None else None
            if host is None:
                raise _no("HOST_NOT_APPROVED", f"The Git host of the remote {name!r} ({redact_remote(url)[:120]}) is not approved here.",
                          "A project can come only from a Git host an administrator approved, so the controller never contacts an unknown address.", ASK_ADMIN + ".")
            if profile not in host.profiles:
                raise _no("PROFILE_NOT_ALLOWED", f"The credential profile {profile!r} is not allowed for the Git host of the remote {name!r}.",
                          "Each approved host names the credential profiles it may be used with, and a different one could send a stored key to the wrong place.", ASK_ADMIN + " to allow it, or use a profile the host allows.")
            matched[host.key] = host
    return [{"scheme": host.scheme, "host": host.host, "port": host.port, "provider": host.provider, "profiles": list(host.profiles), "allowed_networks": list(host.allowed_networks)}
            for host in (matched[key] for key in sorted(matched))]


def _local_provider(body: Mapping[str, Any]) -> str:
    entries = body.get("repositories") or {}
    for key in sorted(entries):
        if entries[key].get("provider") in SUPPORTED_PROVIDERS:
            return str(entries[key]["provider"])
    return SUPPORTED_PROVIDERS[0]


@dataclass(frozen=True)
class InitState:
    """After ``project_init.perform``: the plan it followed and the identity of the ``.git`` it moved in.  The locked replan accepts the post-init discovery against this."""
    plan: project_init.InitPlan
    git: tuple[int, int]


def init_offer(path: str) -> dict[str, Any]:
    """H5: the question and the two ways to answer it.  Option B's commands are exact; the page and the command line show them as they are."""
    return {"question": H5_QUESTION,
            "option_a": {"label": "Set it up for me", "words": "ForgeCommand makes the Git repository in the folder (main branch, your name on a first commit) and writes nothing outside .git. Secret-looking files are left out unless you include them."},
            "option_b": {"label": "I will set it up myself", "commands": [f"cd {path}", "git init -b main", "git add <files>", 'git commit -m "First commit"'],
                         "warning": "Leave secret files (keys, passwords, .env files) out of git add. Then choose Check again.", "check_again": True}}


def _no_git(path: str) -> ModelChangeRefusal:
    offer = init_offer(path)
    commands = "; ".join(offer["option_b"]["commands"])
    return _no("NO_GIT", H5_QUESTION, "Only a folder with its own Git history can be added, and this one has none yet.",
               f"ask for ForgeCommand to set it up (init), or do it yourself: {commands}. {offer['option_b']['warning']}")


def _open_folder(root_path: str, parts: list[str]) -> int:
    """The folder, opened from the approved location one name at a time with no link followed (the caller closes it)."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open(root_path, flags)
    try:
        for part in parts:
            following = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = following
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _changed(what: str) -> ModelChangeRefusal:
    return _no("FOLDER_CHANGED", what, "The plan was made for the folder as it was, and setting up Git in a different one could change files nobody read.", "read the plan again and confirm again.")


@dataclass(frozen=True)
class NewFolder:
    """A folder that does not exist yet inside an approved location: the identities of the location and of the folder's parent, as held now."""
    root: tuple[int, int]
    parent: tuple[int, int]
    name: str

    def binding(self) -> dict[str, object]:
        return {"new_folder": self.name, "root_dev_ino": list(self.root), "parent_dev_ino": list(self.parent)}


def _new_folder(settings: Any, raw: str, root: Any, parts: list[str]) -> tuple[NewFolder | None, Path | None]:
    """``(None, None)`` when the folder exists (the ordinary checks judge it).  When only its last name is missing: the same refusals ``check_live_path`` gives an existing checkout (links, the controller's own
    folders, a shared directory root, an overlap with a registered project), plus one device with the approved location, and ``(NewFolder, the path)``.  Reads no file and runs no Git."""
    pd._check_parts(root.path, parts)
    try:
        parent_fd = _open_folder(root.path, parts[:-1])
    except FileNotFoundError:
        raise _no("NEW_FOLDER_PARENT", "The folder above the new one does not exist.", "ForgeCommand makes one folder at a time, directly inside a folder that is already there.", "make the folder above it first, or choose an existing folder.") from None
    except OSError:
        return None, None       # a link or something else in the way: the ordinary path checks say which
    try:
        try:
            os.stat(parts[-1], dir_fd=parent_fd, follow_symlinks=False)
            return None, None
        except FileNotFoundError:
            pass
        except OSError:
            return None, None
        parent = os.fstat(parent_fd)
        root_fd = _open_folder(root.path, [])
        try:
            root_details = os.fstat(root_fd)
        finally:
            os.close(root_fd)
    finally:
        os.close(parent_fd)
    name = parts[-1]
    if name.casefold() == project_init.DOT_GIT or project_init.TEMP_NAME.fullmatch(name):
        raise _no("PATH_NOT_ALLOWED", "That name is one ForgeCommand keeps for itself.", "A project folder named .git or like ForgeCommand's temporary folder would be mistaken for Git's own data.", "choose another name for the folder.")
    if parent.st_dev != root_details.st_dev:
        raise _no("PATH_NOT_ALLOWED", "The folder would be made on another file system than the approved location.", "A folder that crosses file systems is not under the approved location's rules.", "choose a folder on the same disk as the location.")
    if parent.st_uid != os.geteuid():
        raise _no("PATH_NOT_ALLOWED", "The folder above the new one is not owned by the account the controller runs as.", "Git refuses such a folder, and work run there would not be the controller's own.", "choose a folder whose parent the controller's account owns.")
    checkout = Path(os.path.normpath(raw))
    for guarded in (Path(settings.root), Path(settings.runtime_dir)):
        if rr._related(checkout, guarded.expanduser().resolve()):
            raise _no("PATH_NOT_ALLOWED", "That folder is, or holds, one of the controller's own folders.", "The controller's own state would become part of a repository that work can change.", "choose a folder outside the controller's folders.")
    for grant in settings.directory_grant_roots:
        if checkout == Path(grant).expanduser().resolve():
            raise _no("PATH_NOT_ALLOWED", "That folder is a shared directory root of this controller.", "That folder is shared as a directory, not as a repository.", "choose a folder of its own.")
    for value in rr.read_registry(Path(settings.registry))[1]["repositories"].values():
        if rr._related(checkout, Path(str(value.get("local_checkout", ""))).expanduser().resolve()):
            raise rr.overlap_refusal()
    return NewFolder(_identity(root_details), _identity(parent), name), checkout


@dataclass(frozen=True)
class SetupState:
    """After ``project_init.perform_empty``: the plan it followed, the identity of the ``.git`` that holds the commit now (moved in, or the repository's own), of the folder, and of the new folder's plan-time
    binding when this setup made the folder.  The locked replan accepts the post-setup discovery against this and reads it back as the plan-time binding."""
    empty: project_init.EmptyPlan
    git_dir: tuple[int, int]
    folder: tuple[int, int]
    new: NewFolder | None


SWAP_HOOK: Callable[[str], None] | None = None      # test seam (deterministic tests only): called with "before" / "after" at the start of each folder identity check, so a test can swap the folder at that very point


class Held:
    """F3r15: the approved root's and the folder's parent descriptors, held from the locked replan through the registry replacement.

    ``verify(stage)`` (``"before"`` the registry write, ``"after"`` it) re-reads the folder's directory entry from the HELD parent with ``fstatat(..., AT_SYMLINK_NOFOLLOW)``: it must still be a directory
    with the digested device and inode (so a rename plus a link, or plus another folder, is seen), and ``.git`` likewise from the held folder (an existing checkout, or the one set-up left).  The approved
    location and the walked path are read again too, so a swap of a folder above the held parent is seen.  Anything else raises ``FOLDER_CHANGED`` in words; nothing here reads file contents or runs Git."""

    def __init__(self, root_path: str, parts: list[str], *, root: tuple[int, int], folder: tuple[int, int], git: tuple[int, int] | None) -> None:
        self.root_path, self.parts, self.root, self.folder, self.git = root_path, list(parts), root, folder, git
        self.root_fd = self.parent_fd = self.folder_fd = -1
        try:
            self.root_fd = _open_folder(root_path, [])
            self.parent_fd = _open_folder(root_path, self.parts[:-1])
            self.folder_fd = os.open(self.parts[-1], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self.parent_fd)
            self.parent = _identity(os.fstat(self.parent_fd))
            self._check()
        except BaseException as exc:
            self.close()
            if isinstance(exc, ModelChangeRefusal):
                raise
            if isinstance(exc, OSError):
                raise _changed("The folder could not be opened as it was when it was read.") from None
            raise

    def close(self) -> None:
        for name in ("folder_fd", "parent_fd", "root_fd"):
            descriptor = getattr(self, name)
            setattr(self, name, -1)
            if descriptor >= 0:
                with contextlib.suppress(OSError):
                    os.close(descriptor)

    def verify(self, stage: str) -> None:
        if SWAP_HOOK is not None:
            SWAP_HOOK(stage)
        self._check()

    def _check(self) -> None:
        def folder_changed() -> ModelChangeRefusal:
            return _changed("The folder was moved or replaced while it was being added.")
        try:
            if _identity(os.fstat(self.root_fd)) != self.root:
                raise folder_changed()
            entry = os.stat(self.parts[-1], dir_fd=self.parent_fd, follow_symlinks=False)
            if not stat.S_ISDIR(entry.st_mode) or _identity(entry) != self.folder or _identity(os.fstat(self.folder_fd)) != self.folder:
                raise folder_changed()
            if self.git is not None:
                inner = os.stat(".git", dir_fd=self.folder_fd, follow_symlinks=False)
                if not stat.S_ISDIR(inner.st_mode) or _identity(inner) != self.git:
                    raise folder_changed()
            again = _open_folder(self.root_path, self.parts[:-1])       # the path as it resolves now: a folder above the held parent that was swapped no longer leads to it
            try:
                if _identity(os.fstat(again)) != self.parent:
                    raise folder_changed()
            finally:
                os.close(again)
        except OSError:
            raise folder_changed() from None


def _identity(details: os.stat_result) -> tuple[int, int]:
    return (details.st_dev, details.st_ino)


def _plan_init(settings: Any, root_path: str, parts: list[str], found: Any, folder_fd: int | None) -> project_init.InitPlan:
    own = folder_fd is None
    try:
        descriptor = _open_folder(root_path, parts) if own else folder_fd
    except OSError:
        raise _changed("The folder could not be opened as it was when it was read.") from None
    try:
        details = os.fstat(descriptor)
        if (details.st_dev, details.st_ino) != tuple(found.folder):
            raise _changed("The folder is not the one that was read.")
        return project_init.plan(descriptor, cap_mib=int(settings.project_size_cap_mib))
    finally:
        if own:
            os.close(descriptor)


def _first_commit_step(git_here: str, push: bool) -> str:
    """The commands that make a first commit.  A bare ``commit`` fails in a new repository (nothing is staged), so the step stages the files first, and an empty folder gets an empty commit."""
    text = (f"make a first commit: run {git_here} add -A, then {git_here} commit -m \"First commit\". "
            f"If the folder is empty, run {git_here} commit --allow-empty -m \"First commit\" instead")
    return text + (f". Then push it ({git_here} push -u origin HEAD) and add it again." if push else ", then add it again.")


def _default_branch_step(git_here: str, branches: tuple[str, ...] | None) -> str:
    """What to run when a checkout records no default branch of origin, chosen from the branches it knows (``None``: they could not be listed)."""
    if branches is not None and not branches:
        return f"push your work ({git_here} push -u origin HEAD) or, if origin already has branches, fetch them ({git_here} fetch origin), then add it again."
    name = plain_main_branch(branches or ())
    if name is not None:
        return f"run {git_here} remote set-head origin {shlex.quote(name)}, then add it again. If that is not the project's main line, name the right branch of origin instead."
    return (f"run {git_here} remote set-head origin BRANCH with the project's main line in place of BRANCH ({git_here} branch -r lists the branches after origin/), "
            f"then add it again. {git_here} remote set-head origin --auto asks the remote instead.")


def build_plan(settings: Any, db: Any, *, account_id: str, path: str, repository_id: str | None, credential_profile: str | None = None, discover: Callable[..., Any] | None = None, init: bool = False,
               init_state: InitState | None = None, folder_fd: int | None = None, own_add_id: str | None = None, measure: bool = True, hold: bool = False, setup: str | None = None,
               setup_state: SetupState | None = None) -> dict[str, Any]:
    """The plan for adding the existing checkout at ``path`` (see the module text for the order).  ``measure`` False (the confirm's locked replan only) skips the project size check of an existing
    checkout (F9r7: an add-time gate, not a quota; the cap itself stays bound in the digest).  Returns the plan in ``repo_register.build``'s shape, or raises ``ModelChangeRefusal``."""
    raw = str(path)
    if not raw or "\0" in raw or len(raw) > _PATH_LIMIT or not os.path.isabs(raw) or ".." in raw.split("/"):
        raise _no("PATH_NOT_ALLOWED", "That is not a plain absolute path.", "A relative path, or one with .., could point outside the approved location.", "give the folder's full path, starting with /, with no .. in it.")
    _account_facts(db, account_id, settings, own_add_id)
    root, parts = _location(settings, account_id, raw)
    if not parts:
        raise _no("PATH_NOT_ALLOWED", "That is the approved location itself, not a folder inside it.", "A project is one folder below the approved location.", "choose the folder of one project inside it.")
    if setup not in (None, project_init.SETUP_EMPTY):
        raise _no("SETUP_CHOICE", "That setup choice is not one ForgeCommand offers.", "Only the empty first commit is offered besides setting up Git with the folder's files.", f"leave the choice out, or use {project_init.SETUP_EMPTY}.")
    if setup is not None and init:
        raise _no("SETUP_CHOICE", "Two ways to set up Git were chosen.", "Setting up Git with the folder's files and the empty first commit are different commits.", "choose one of them.")
    new, new_checkout = _new_folder(settings, raw, root, parts) if setup is not None and init_state is None and setup_state is None else (None, None)
    checkout = new_checkout if new is not None else rr.check_live_path(settings, raw, private_overlap=True)
    profile = credential_profile or rr.DEFAULT_CREDENTIAL_PROFILE
    if not rr.PROFILE_NAME.fullmatch(profile):
        raise _no("CREDENTIAL_PROFILE", f"{profile[:64]!r} is not a usable credential profile name.", "It is written into the registry.", "use letters, digits, dots, dashes and underscores.")
    cap_bytes = int(settings.project_size_cap_mib) * pd.MIB
    if new is not None:       # no folder yet: nothing to read, so nothing is discovered (the plan binds the identities of the location and of the folder's parent instead)
        found = pd.Discovery(root=new.root, folder=(0, 0), git_dir=None, has_git=False, config_sha256=None, remotes={}, head_branch=None, head_sha=None, origin_default_branch=None)
    else:
        found = (discover or pd.discover)(root.path, parts, size_cap_bytes=cap_bytes) if measure else (discover or pd.discover)(root.path, parts)
    init_plan: project_init.InitPlan | None = None
    empty: project_init.EmptyPlan | None = None
    real = found       # what was actually read (the held identities come from it)
    if setup_state is not None:      # the locked replan after the empty first commit: only the state perform_empty left is accepted, and it is read back as the plan-time binding
        if (not found.has_git or found.git_dir != setup_state.git_dir or tuple(found.folder) != setup_state.folder or found.remotes or found.head_branch != setup_state.empty.branch or found.head_sha is None):
            raise _changed("The folder is not as ForgeCommand left it after setting up Git.")
        if setup_state.new is not None:
            found = pd.Discovery(root=setup_state.new.root, folder=(0, 0), git_dir=None, has_git=False, config_sha256=None, remotes={}, head_branch=None, head_sha=None, origin_default_branch=None)
        elif setup_state.empty.kind == project_init.KIND_NO_COMMIT:
            found = replace(found, head_sha=None)
        else:
            found = replace(found, has_git=False, git_dir=None, config_sha256=None, head_branch=None, head_sha=None, origin_default_branch=None)
        empty = setup_state.empty
    elif init_state is not None:       # the locked replan after Git was set up: only the state perform left is accepted, and it is read back as the pre-init binding
        if (not found.has_git or found.git_dir != init_state.git or tuple(found.folder) != (init_state.plan.device, init_state.plan.inode) or found.remotes or found.head_branch != "main" or found.head_sha is None):
            raise _changed("The folder is not as ForgeCommand left it after setting up Git.")
        found = replace(found, has_git=False, git_dir=None, config_sha256=None, head_branch=None, head_sha=None, origin_default_branch=None)
        init_plan = init_state.plan
    elif not found.has_git:
        if setup is not None:
            empty = project_init.empty_plan(project_init.KIND_NEW_FOLDER if new is not None else project_init.KIND_NO_REPOSITORY, "main")
        elif not init:
            raise _no_git(raw)
        else:
            init_plan = _plan_init(settings, root.path, parts, found, folder_fd)
    elif setup is not None and found.head_sha is None and found.head_branch is not None and not found.remotes:
        empty = project_init.empty_plan(project_init.KIND_NO_COMMIT, found.head_branch)       # a repository with no commit: the plan names the one commit it would make
    if init_plan is None and empty is None and found.head_sha is None:
        git_here = f"git -C {shlex.quote(raw)}"
        raise _no("NO_COMMITS", "That Git repository has no commits yet.", "A project needs a first commit to build on.", _first_commit_step(git_here, "origin" in found.remotes))
    if init_plan is None and empty is None and found.head_branch is None:
        raise _no("NO_COMMITS", "That Git repository has no commit on a branch yet.", "A project needs a first commit to build on.", _first_commit_step(f"git -C {shlex.quote(raw)}", False))
    before, body, _status = rr.read_registry(Path(settings.registry))
    if found.remotes:
        matched = _remote_authority(settings, found.remotes, profile)
        origin = found.remotes.get("origin")
        if not origin:
            raise _no("NO_ORIGIN", "That repository has remotes but none is named origin.", "ForgeCommand follows the remote named origin as the project's source of truth.", "name the project's main remote origin (git remote rename), then add it again.")
        branch = found.origin_default_branch
        if branch is None:
            raise _no("NO_DEFAULT_BRANCH", "The default branch of origin could not be found in that checkout.", "ForgeCommand needs to know which branch is the project's main line.",
                      _default_branch_step(f"git -C {shlex.quote(raw)}", found.origin_branches))
        remote_url = origin[0]
        key = canonical_remote(remote_url)
        host = next(item for item in settings.project_git_hosts if item.key == key)
        owner, name = rr._owner_and_name(remote_url, checkout)
        provider, network = host.provider, "none"
    else:
        if profile != rr.DEFAULT_CREDENTIAL_PROFILE:
            raise _no("PROFILE_NOT_ALLOWED", "A project with no remote uses no credential profile.", "Nothing is contacted, so a stored key would have nothing to be used for.", "leave the credential profile out.")
        matched, remote_url, branch, owner, name, provider, network = [], LOCAL_ONLY_REMOTE, (empty.branch if empty is not None else found.head_branch) or "main", "local", checkout.name, _local_provider(body), "none"
    if provider not in SUPPORTED_PROVIDERS:
        raise _no("PROVIDER", f"The Git host's provider {provider!r} is not one ForgeCommand supports ({', '.join(SUPPORTED_PROVIDERS)}).", "The entry would not load.", ASK_ADMIN + " to fix the host's provider.")
    policy_profile = settings.workspace_policy_profile
    policies = policy_store.read_current(settings, policy_store.POLICIES)
    if policy_profile not in (policies.document.get("profiles") or {}):
        raise _no("POLICY_PROFILE", f"The controller's default policy profile {policy_profile!r} is not defined in its policies.", "Work in the project would have no rules to follow.", "ask an administrator to fix the controller's policies.")
    repository_id = repository_id or f"{owner}/{name}"      # PX1h-2c: the read may leave the id out; the default is the command line's (owner/name read from the remote, or local/<folder>)
    if not rr.REPOSITORY_ID.fullmatch(repository_id) or ".." in repository_id or repository_id.endswith("/"):
        raise _no("REPOSITORY_ID", f"{repository_id[:80]!r} is not a usable project id.", "It is the name used in every command and record.", "use letters, digits, dots, dashes, underscores and slashes.")
    repositories = dict(body["repositories"])
    if repository_id in repositories:
        raise _no("DUPLICATE_ID", f"A project with the id {repository_id!r} is already registered.", "A registered project is never replaced.", "choose a different id.")
    for key, value in repositories.items():
        if str(Path(str(value.get("local_checkout", ""))).expanduser().resolve()) == str(checkout):
            raise rr.overlap_refusal()      # H7r15: the same folder as a registered project; never names it or its id
    rr.check_id_never_used(settings, repository_id)
    entry = {"provider": provider, "owner_or_namespace": owner, "remote_url": remote_url, "authoritative_remote": "origin", "local_checkout": str(checkout), "default_branch": branch,
             "visibility": "private", "network_requirement": network, "credential_profile": profile, "policy_profile": policy_profile, "integration_strategy": "change_request", "publication_targets": []}
    repositories[repository_id] = entry
    registry_path = Path(settings.registry)
    new_body = {"schema_version": "1.0", "version": f"repo-add.{len(repositories)}-{repository_id.rsplit('/', 1)[-1]}"[:64], "repositories": repositories}
    after = rr._render(new_body)
    before_sha = rr._sha(before) if before is not None else "absent"
    authority = {"root": root.to_fact(), "hosts": matched, "profile": profile, "project_size_cap_mib": int(settings.project_size_cap_mib), "account_id": account_id}
    inputs = {"repository_id": repository_id, "entry": entry}
    if init_plan is not None:
        inputs["init"] = {"digest": init_plan.digest, "count": init_plan.count, "bytes": init_plan.bytes, "cap_mib": init_plan.cap_mib}
    if empty is not None:
        inputs["setup"] = empty.to_fact()
    planned_new = new if new is not None else (setup_state.new if setup_state is not None else None)
    binding = {**(planned_new.binding() if planned_new is not None else found.binding()), "policies_sha256": policies.digest}
    digest = rr._sha(rr._canonical({"before_sha256": before_sha, "after_sha256": rr._sha(after), "inputs": inputs, "registry": str(registry_path), "checkout_binding": binding, "source_authority": authority}))
    held = None
    if hold and new is not None:
        raise _changed("The folder did not exist yet when the plan was read.")
    if hold:       # F3r15: the locked replan keeps the root's and the folder's parent descriptors open for the confirm; whoever receives the plan closes them (``Controller.add_planned_repository``)
        git = init_state.git if init_state is not None else (setup_state.git_dir if setup_state is not None else (tuple(found.git_dir) if found.git_dir is not None else None))
        held = Held(root.path, parts, root=tuple(real.root), folder=tuple(real.folder), git=git)
    return {"repository_id": repository_id, "entry": entry, "registry_file": str(registry_path), "file_exists": before is not None, "local_only": not found.remotes, "_held": held,
            "before": {"sha256": before_sha, "repository_ids": sorted(body["repositories"])}, "after": {"sha256": rr._sha(after), "repository_ids": sorted(repositories), "adds": {repository_id: entry}},
            "inputs": inputs, "checkout_binding": binding, "source_authority": authority, "digest": digest, "init": init_plan.to_fact() if init_plan is not None else None, "_init_plan": init_plan,
            "setup": empty.to_fact() if empty is not None else None, "_empty_plan": empty, "_new_folder": new, "_before": before, "_after": after, "_mode": 0o600}


def public(plan: Mapping[str, Any]) -> dict[str, Any]:
    """What a person sees of a plan: the project, the entry it would get, whether it is local-only, and the digest to confirm.  Never the approved locations, hosts or other accounts."""
    shown = {"repository_id": plan["repository_id"], "entry": dict(plan["entry"]), "local_only": plan["local_only"], "digest": plan["digest"]}
    if plan.get("init") is not None:
        shown["init"] = dict(plan["init"])
    if plan.get("setup") is not None:
        shown["setup"] = dict(plan["setup"])
    return shown


# ================================================================================================= the journal for the registry write
class Journal:
    """The hook ``Controller.add_planned_repository`` calls inside its registry lock: journal ``started`` before the write, ``done`` after it, ``abandoned`` when the write fails."""

    def __init__(self, db: Any, *, account_id: str, actor: str, controller_version: str, policy_version: str) -> None:
        self.db, self.account_id, self.actor = db, account_id, actor
        self.controller_version, self.policy_version = controller_version, policy_version
        self.folder = ""

    def start(self, plan: Mapping[str, Any]) -> str:
        self.folder = str(plan["entry"]["local_checkout"])
        try:
            return project_adds.start(self.db, account_id=self.account_id, plan_digest=plan["digest"], source_kind="folder", repository_id=plan["repository_id"], path=plan["entry"]["local_checkout"])
        except project_adds.ProjectAddError as exc:
            raise _no("ADD_IN_PROGRESS", "That project is already being added, or the add could not be recorded.", "Two adds of one project at once could lose one.", "wait a moment and try again.") from exc

    def done(self, add_id: str) -> None:
        project_adds.done(self.db, add_id, actor=self.actor, controller_version=self.controller_version, policy_version=self.policy_version)

    def _notice(self, reason: str) -> str | None:
        """F3r15: an add undone because the folder changed (after the registry was written, or just before it was) leaves an Admin notice (a swap at that point is not a slip of the person's)."""
        where = f"The folder {self.folder or 'of a project add'} was moved or replaced while ForgeCommand was adding it as a project. "
        advice = "Check who may write in that approved location, and look at the folder before it is added again."
        if reason.startswith(rr.FOLDER_CHANGED_AFTER):
            return where + "The registry was put back as it was and nothing was registered. " + advice
        if reason.startswith(rr.FOLDER_CHANGED_BEFORE_WRITE):
            return where + "The registry was not changed and nothing was registered. " + advice
        return None

    def abandon(self, add_id: str, reason: str) -> None:
        project_adds.abandoned(self.db, add_id, reason=reason, notice=self._notice(reason), controller_version=self.controller_version, policy_version=self.policy_version)


class InitJournal(Journal):
    """The journal of an add that set up Git.  The row was started before the work, so ``start`` returns it and writes no second one.  ``abandon`` (and ``undo``, for a refusal before the registry write)
    first removes the ``.git`` this request moved in, through the held folder descriptor and only when its identity matches, then journals ``abandoned``; when the removal is not possible the Admin notice
    names the path and its device and inode (F6r4).  Once ``done`` has been tried the project is registered and nothing is removed."""

    def __init__(self, db: Any, *, add_id: str, folder_fd: int, path: str, git: tuple[int, int], **kwargs: Any) -> None:
        super().__init__(db, **kwargs)
        self.add_id, self.folder_fd, self.path, self.git = add_id, folder_fd, path, git
        self.folder = path
        self.finished = False
        self.made_what = "the .git"      # what the words below call the thing this request made

    def _remove(self) -> str | None:
        """Take away what this request made; ``None`` when it is gone, otherwise the plain words about what was left."""
        return project_init.remove_moved(self.folder_fd, self.git)

    def start(self, plan: Mapping[str, Any]) -> str:
        return self.add_id

    def done(self, add_id: str) -> None:
        self.finished = True       # the registry lists the project from here on: the .git is part of it and is never removed
        super().done(add_id)

    def abandon(self, add_id: str, reason: str) -> None:
        self.undo(reason)

    def undo(self, reason: str) -> None:
        if self.finished:
            return
        self.finished = True
        try:
            leftover = self._remove()
        except Exception as exc:  # noqa: BLE001 - the notice below says what to check
            leftover = f"ForgeCommand could not remove it ({type(exc).__name__})."
        if leftover is None:
            project_adds.abandoned(self.db, self.add_id, reason=f"{reason}; {self.made_what} ForgeCommand made was removed", notice=self._notice(reason), controller_version=self.controller_version, policy_version=self.policy_version)
            return
        project_adds.abandoned(self.db, self.add_id, reason=f"{reason}; {self.made_what} ForgeCommand made could not be removed", seen=self.git, controller_version=self.controller_version, policy_version=self.policy_version,
                               notice=f"ForgeCommand set up Git in {self.path} but the add did not finish, and {self.made_what} it made is still there (device {self.git[0]}, inode {self.git[1]}). {leftover} "
                                      "Look at it, and delete it only if it is the one ForgeCommand made." + (" " + (self._notice(reason) or "")).rstrip())


class SetupJournal(InitJournal):
    """The journal of an add that made the empty first commit.  ``undo`` takes away what this request made, newest first: the commit (a repository that had none: the branch file, matched by identity) or the ``.git``
    moved in, then the folder this request made, with ``rmdir`` and only when it is still empty and still the same folder.  What cannot be removed is named in the Admin notice."""

    def __init__(self, db: Any, *, state: SetupState, made: tuple[int, int], parent_fd: int, name: str, made_folder: tuple[int, int] | None, **kwargs: Any) -> None:
        super().__init__(db, git=state.git_dir, **kwargs)
        self.state, self.made, self.parent_fd, self.name, self.made_folder = state, made, parent_fd, name, made_folder
        unborn = state.empty.kind == project_init.KIND_NO_COMMIT
        self.made_what = "the first commit" if unborn else "the .git"
        if unborn:
            self.git = made      # the identity a notice names is the branch file

    def _remove(self) -> str | None:
        if self.state.empty.kind == project_init.KIND_NO_COMMIT:
            leftover = project_init.remove_commit(self.folder_fd, self.state.empty.branch, self.made)
        else:
            leftover = project_init.remove_moved(self.folder_fd, self.made)
        if leftover is None and self.made_folder is not None:
            leftover = project_init.remove_made_folder(self.parent_fd, self.name, self.made_folder)
        return leftover


# ================================================================================================= the read (PX1h-2c)
READ_PARAMS = {"path", "credential_profile", "project_id", "setup"}


def read_plan(settings: Any, db: Any, principal: Any, viewer: Any, query: Mapping[str, str]) -> dict[str, Any]:
    """GET /api/v1/projects/add-plan: the plan ``project.add`` would check, for a person to read before confirming.  Judged like the intent (``principal_refusal``), counted by ``plan_requests_left``.
    Writes nothing.  Only ``public(plan)`` is returned; a refusal about another account's project is worded without naming it."""
    from .intents import IntentForbidden, IntentInvalid, IntentRateLimited
    refusal = principal_refusal(principal, viewer)
    if refusal is not None:
        raise IntentForbidden(refusal)
    extra = sorted(set(query) - READ_PARAMS)
    if extra or not query.get("path"):
        raise IntentInvalid("Ask for a plan with ?path=<the full path of the project's folder>, and optionally credential_profile=, project_id= and setup=empty-commit. Nothing was read.")
    setup = query.get("setup") or None
    if setup is not None and setup != project_init.SETUP_EMPTY:
        raise IntentInvalid(f"setup= is {project_init.SETUP_EMPTY}: ForgeCommand makes an empty first commit where there is none. Nothing was read.")
    account_id = str(viewer.account["account_id"])
    if not plan_requests_left(db, account_id):
        raise IntentRateLimited(f"You have asked for {MAX_PLANS_PER_HOUR} add plans in the last hour. The limit keeps a stuck page or a script from making the controller read folders without end. Wait a while, then try again.")
    try:
        plan = build_plan(settings, db, account_id=account_id, path=query["path"], repository_id=query.get("project_id") or None, credential_profile=query.get("credential_profile") or None, init=setup is None, setup=setup)
    except ModelChangeRefusal as exc:
        raise IntentInvalid(_say(exc)[:900]) from None
    except (ConductorError, OSError, ValueError) as exc:
        raise IntentInvalid(_say(exc)[:900]) from None
    answer: dict[str, Any] = {"schema_version": "1.0", "plan": {**public(plan), "path": query["path"]}}
    if plan.get("init") is not None:
        answer["init_offer"] = init_offer(str(Path(plan["entry"]["local_checkout"])))
    return answer


# ================================================================================================= the intent
class ProjectAdd:
    """The ``project.add`` intent.  ``controller`` gives the running Controller, ``viewer(principal)`` the request authority's view, ``principal()`` who is asking (for the precondition)."""

    def __init__(self, *, db: Any, controller: Callable[[], Any], viewer: Callable[[Any], Any], principal: Callable[[], Any], connection: Callable[[], Any] | None = None) -> None:
        self.db, self._controller, self._viewer, self._principal = db, controller, viewer, principal
        self._connection = connection or (lambda: None)      # the write transaction the intent's precondition runs in, when there is one

    def plan_read(self, principal: Any, query: Mapping[str, str]) -> dict[str, Any]:
        return read_plan(self._controller().settings, self.db, principal, self._viewer(principal), query)

    def validate(self, target: str, params: dict[str, Any]) -> None:
        from .intents import IntentInvalid
        extra = sorted(set(params) - PARAMS - {"actor"})
        if extra:
            raise IntentInvalid(f"params has unsupported field(s): {', '.join(extra)}. Allowed: {', '.join(sorted(PARAMS))}.")
        if not rr.REPOSITORY_ID.fullmatch(target) or ".." in target or target.endswith("/"):
            raise IntentInvalid("The target is the project id to register: letters, digits, dots, dashes, underscores and slashes (for example example/project).")
        if not isinstance(params.get("path"), str) or not params["path"] or len(params["path"]) > _PATH_LIMIT:
            raise IntentInvalid("params.path is required: the full path of the project's folder, as text.")
        if "credential_profile" in params and (not isinstance(params["credential_profile"], str) or not rr.PROFILE_NAME.fullmatch(params["credential_profile"])):
            raise IntentInvalid("params.credential_profile is a profile name: letters, digits, dots, dashes and underscores.")
        if "setup" in params:
            if params["setup"] != project_init.SETUP_EMPTY:
                raise IntentInvalid(f"params.setup is {project_init.SETUP_EMPTY}: ForgeCommand makes an empty first commit where there is none. Leave it out to add a repository that already has one.")
            if params.get("init") is True or "include_secret" in params:
                raise IntentInvalid("params.setup and params.init are two different first commits: choose one. Nothing was changed.")
        if "cloud_wish" in params:
            wish = params["cloud_wish"]
            if not (isinstance(wish, bool) or (isinstance(wish, str) and len(wish) <= MAX_CLOUD_WISH)):
                raise IntentInvalid(f"params.cloud_wish is true or false, or a short text of at most {MAX_CLOUD_WISH} characters. It is kept with the add; nothing is granted.")
        if "init" in params and not isinstance(params["init"], bool):
            raise IntentInvalid("params.init is true or false: true asks ForgeCommand to set up Git in a folder that has none.")
        if "include_secret" in params:
            chosen = params["include_secret"]
            if not params.get("init"):
                raise IntentInvalid("params.include_secret goes with params.init true: it names secret-looking files to include in the first commit.")
            if (not isinstance(chosen, list) or len(chosen) > MAX_INCLUDE_SECRET
                    or any(not isinstance(item, dict) or set(item) - {"name", "secret_checked"} or not isinstance(item.get("name"), str) or not item["name"] for item in chosen)):
                raise IntentInvalid('params.include_secret is a list of {"name": <file name from the plan>, "secret_checked": true}, one for each secret-looking file to include.')
            if any(item.get("secret_checked") is not True for item in chosen):
                raise IntentInvalid("To include a secret-looking file you must check \"I have checked this file holds no secret\" for it (secret_checked: true). Nothing was changed.")
        digest = params.get("plan_digest")
        if not isinstance(digest, str) or not rr.DIGEST.fullmatch(digest):
            raise IntentInvalid("params.plan_digest is required: the digest of the plan you read, 64 lowercase hex characters.")

    def _plan(self, principal: Any, target: str, params: Mapping[str, Any], *, count: bool) -> dict[str, Any]:
        """The plan, or a ``ModelChangeRefusal``.  Who asks is judged first; ``count`` adds the plan to the account's hourly count."""
        viewer = self._viewer(principal)
        refusal = principal_refusal(principal, viewer)
        if refusal is not None:
            raise ConductorError(refusal)
        account_id = str(viewer.account["account_id"])
        if count and not plan_requests_left(self.db, account_id, connection=self._connection()):
            raise _no("PLAN_LIMIT", f"You have asked for {MAX_PLANS_PER_HOUR} add plans in the last hour.", "The limit keeps a stuck page or a script from making the controller read folders without end.", "wait a while, then try again.")
        settings = self._controller().settings
        return build_plan(settings, self.db, account_id=account_id, path=str(params.get("path")), repository_id=target, credential_profile=params.get("credential_profile"), init=params.get("init") is True, setup=params.get("setup"))

    def facts(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """The precondition: the plan (its digest is what the confirm carries), or the reason there is no plan.  Never raises."""
        try:
            return {**public(self._plan(self._principal(), target, params, count=True)), "path": params.get("path")}
        except (ConductorError, OSError, ValueError) as exc:
            return {"repository_id": target, "path": params.get("path"), "problem": _say(exc)[:900]}

    def execute(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        controller = self._controller()
        if not hasattr(controller, "add_planned_repository"):
            raise ConductorError("The controller is not running in this process, so a project cannot be added from here. Nothing was changed.")
        viewer = self._viewer(principal)
        refusal = principal_refusal(principal, viewer)
        if refusal is not None:
            raise ConductorError(refusal)
        account_id = str(viewer.account["account_id"])
        if params.get("setup") is not None:
            return self._execute_setup(principal, controller, target, params, account_id)
        if params.get("init") is True:
            return self._execute_init(principal, viewer, controller, target, params, account_id)

        def replan() -> dict[str, Any]:       # runs under the registry lock, against the live settings and the account as it is now (F1r2/F2r2)
            return build_plan(controller.settings, self.db, account_id=account_id, path=str(params["path"]), repository_id=target, credential_profile=params.get("credential_profile"), measure=False, hold=True)
        journal = Journal(self.db, account_id=account_id, actor=principal.principal_id, controller_version=_version(), policy_version=controller.policy.version)
        try:
            done = controller.add_planned_repository(params["plan_digest"], replan, actor=principal.principal_id, journal=journal)
        except ModelChangeRefusal as exc:
            raise ConductorError(_say(exc)) from None
        except (ConductorError, OSError, ValueError) as exc:
            raise ConductorError(str(exc)[:600]) from None
        return self._with_wish({"repository_id": target, "words": f"Added {target}. It is private to you until you share it. The running controller uses it from the next dispatch cycle.", "plan_digest": params["plan_digest"], **done}, params, principal, account_id)

    def _with_wish(self, result: dict[str, Any], params: Mapping[str, Any], principal: Any, account_id: str) -> dict[str, Any]:
        if "cloud_wish" in params:
            result["cloud_wish"] = params["cloud_wish"]      # kept on the result for the next step; nothing is granted here
            if params["cloud_wish"] and not self._may_grant_cloud(principal):
                # ECO-D-616 option 1: a member's wish becomes one Admin notice; the project works on this machine now and the administrator grants on the cloud card as today.
                with contextlib.suppress(Exception):      # the add is done; a notice that could not be written must not undo it
                    project_adds.file_cloud_wish(self.db, account_id=account_id, repository_id=str(result["repository_id"]), controller_version=_version(), policy_version="project-add")
        return result

    def _may_grant_cloud(self, principal: Any) -> bool:
        """Only an administrator (or the workstation, which is one) grants cloud access from the cloud card; everyone else who adds a project and asks for it files the notice."""
        viewer = self._viewer(principal)
        return not viewer.blocked and bool(viewer.admin)

    def _execute_setup(self, principal: Any, controller: Any, target: str, params: dict[str, Any], account_id: str) -> dict[str, Any]:
        """The empty first commit (setup=empty-commit), then the add.  A new folder is made first, inside the held parent.  The journal row is written before anything is made in a folder that exists; the locked
        replan accepts only the state ``perform_empty`` left, and a failure at any later step takes away what this request made, newest first."""
        settings = controller.settings
        if failed_inits_today(self.db, account_id) >= MAX_FAILED_INITS_PER_DAY:
            raise ConductorError(f"INIT_LIMIT: Setting up Git for you has failed {MAX_FAILED_INITS_PER_DAY} times in the last day. The limit keeps a stuck folder from being tried over and over. "
                                 "Set up Git in the folder yourself, or ask an administrator to look at why it fails. Nothing was changed.")
        raw = str(params["path"])
        try:
            root, parts = _location(settings, account_id, raw)
            plan = build_plan(settings, self.db, account_id=account_id, path=raw, repository_id=target, credential_profile=params.get("credential_profile"), setup=project_init.SETUP_EMPTY)
        except ModelChangeRefusal as exc:
            raise ConductorError(_say(exc)) from None
        except (ConductorError, OSError, ValueError) as exc:
            raise ConductorError(str(exc)[:600]) from None
        if plan["digest"] != params["plan_digest"]:
            raise ConductorError(_say(_no("PLAN_STALE", "That digest is not this change's digest.", "The folder, the registry or a setting is not what the plan described.", "read the plan again and confirm again.")))
        empty, new = plan.get("_empty_plan"), plan.get("_new_folder")
        if empty is None:      # the repository already has a commit: an ordinary add, and no Git runs
            return self._register(controller, principal, target, params, account_id, None, setup=project_init.SETUP_EMPTY)
        parent_fd = folder_fd = -1
        made_folder: tuple[int, int] | None = None
        try:
            try:
                if new is not None:
                    parent_fd = _open_folder(root.path, parts[:-1])
                    if _identity(os.fstat(parent_fd)) != new.parent:
                        raise _changed("The folder above the new one is not the one that was read.")
                    folder_fd, made_folder = project_init.make_folder(parent_fd, new.name)
                else:
                    folder_fd = _open_folder(root.path, parts)
                    if list(_identity(os.fstat(folder_fd))) != list(plan["checkout_binding"]["checkout_dev_ino"]):
                        raise _changed("The folder is not the one that was read.")
            except ModelChangeRefusal as exc:
                raise ConductorError(_say(exc)) from None
            except OSError:
                raise ConductorError(_say(_changed("The folder could not be opened as it was when it was read."))) from None
            return self._setup_in_folder(principal, controller, target, params, account_id, plan, empty, new, folder_fd, parent_fd, made_folder)
        finally:
            for descriptor in (folder_fd, parent_fd):
                if descriptor >= 0:
                    os.close(descriptor)

    def _setup_in_folder(self, principal: Any, controller: Any, target: str, params: dict[str, Any], account_id: str, plan: dict[str, Any], empty: project_init.EmptyPlan, new: NewFolder | None,
                         folder_fd: int, parent_fd: int, made_folder: tuple[int, int] | None) -> dict[str, Any]:
        versions = {"controller_version": _version(), "policy_version": controller.policy.version}
        checkout = plan["entry"]["local_checkout"]
        name = os.path.basename(checkout)
        temp = project_init.new_temp_name()

        def unmake(why: str) -> str:      # only a folder this request made, and only while it is still empty and the same folder
            leftover = project_init.remove_made_folder(parent_fd, name, made_folder) if made_folder is not None else None
            return why + (f" {leftover}" if leftover else "")
        try:
            add_id = project_adds.start(self.db, account_id=account_id, plan_digest=plan["digest"], source_kind="init", repository_id=plan["repository_id"], path=checkout, parent_path=checkout,
                                        temp_name=temp, final_name=project_init.DOT_GIT)
        except project_adds.ProjectAddError:
            unmake("")
            raise ConductorError("ADD_IN_PROGRESS: That project is already being added, or the add could not be recorded. Two adds of one project at once could lose one. Wait a moment and try again. Nothing was changed.") from None
        except BaseException:
            unmake("")
            raise
        unborn = empty.kind == project_init.KIND_NO_COMMIT
        try:
            git_before = _identity(os.stat(project_init.DOT_GIT, dir_fd=folder_fd, follow_symlinks=False)) if unborn else None
            if git_before is not None:
                project_adds.created(self.db, add_id, dev=git_before[0], ino=git_before[1])
            made = project_init.perform_empty(folder_fd, empty, when=datetime.now(UTC), temp_name=temp, on_created=lambda dev, ino: project_adds.created(self.db, add_id, dev=dev, ino=ino),
                                              on_moved=lambda dev, ino: project_adds.moved(self.db, add_id, dev=dev, ino=ino))
        except BaseException as exc:
            words = str(exc)[:600] if isinstance(exc, (ConductorError, OSError)) else f"Setting up Git failed ({type(exc).__name__})."
            words = unmake("setting up Git failed; what ForgeCommand had made was removed: " + words)
            try:
                project_adds.abandoned(self.db, add_id, reason=words[:900], **versions)
            except Exception:  # noqa: BLE001 - the original failure is the one to report; start-up recovery settles the row
                pass
            if isinstance(exc, (ConductorError, OSError)):
                raise ConductorError(words) from None
            raise
        state = SetupState(empty, git_before if git_before is not None else made, _identity(os.fstat(folder_fd)), new)
        journal = SetupJournal(self.db, state=state, made=made, parent_fd=parent_fd, name=name, made_folder=made_folder, add_id=add_id, folder_fd=folder_fd, path=checkout,
                               account_id=account_id, actor=principal.principal_id, **versions)
        try:
            return self._register(controller, principal, target, params, account_id, journal, setup_state=state, setup=project_init.SETUP_EMPTY, own=add_id)
        except BaseException as exc:
            try:
                journal.undo("the project could not be registered after Git was set up: " + (str(exc)[:150] or type(exc).__name__))
            except Exception:  # noqa: BLE001 - recovery settles the row at the next start
                pass
            raise

    def _execute_init(self, principal: Any, viewer: Any, controller: Any, target: str, params: dict[str, Any], account_id: str) -> dict[str, Any]:
        """Option A (H5, F4r2, F6r4): set up Git in the folder, then register it.  The work and the journal row happen before the registry lock; the locked replan accepts only the state perform left."""
        settings = controller.settings
        if failed_inits_today(self.db, account_id) >= MAX_FAILED_INITS_PER_DAY:
            raise ConductorError(f"INIT_LIMIT: Setting up Git for you has failed {MAX_FAILED_INITS_PER_DAY} times in the last day. The limit keeps a stuck folder from being tried over and over. "
                                 "Set up Git in the folder yourself, or ask an administrator to look at why it fails. Nothing was changed.")
        include = frozenset(str(item["name"]) for item in params.get("include_secret") or [])
        raw = str(params["path"])
        try:
            root, parts = _location(settings, account_id, raw)
            descriptor = _open_folder(root.path, parts)
        except ModelChangeRefusal as exc:
            raise ConductorError(_say(exc)) from None
        except OSError:
            raise ConductorError(_say(_changed("The folder could not be opened as it was when it was read."))) from None
        try:
            return self._init_in_folder(principal, controller, target, params, account_id, descriptor, include, raw)
        finally:
            os.close(descriptor)

    def _init_in_folder(self, principal: Any, controller: Any, target: str, params: dict[str, Any], account_id: str, descriptor: int, include: frozenset[str], raw: str) -> dict[str, Any]:
        settings = controller.settings
        try:
            plan = build_plan(settings, self.db, account_id=account_id, path=raw, repository_id=target, credential_profile=params.get("credential_profile"), init=True, folder_fd=descriptor)
        except ModelChangeRefusal as exc:
            raise ConductorError(_say(exc)) from None
        except (ConductorError, OSError, ValueError) as exc:
            raise ConductorError(str(exc)[:600]) from None
        if plan["digest"] != params["plan_digest"]:
            raise ConductorError(_say(_no("PLAN_STALE", "That digest is not this change's digest.", "The folder, the registry or a setting is not what the plan described.", "read the plan again and confirm again.")))
        init_plan = plan.get("_init_plan")
        if init_plan is None:      # the folder already has Git: an ordinary add of an existing checkout
            return self._register(controller, principal, target, params, account_id, None)
        versions = {"controller_version": _version(), "policy_version": controller.policy.version}
        checkout = plan["entry"]["local_checkout"]
        temp = project_init.new_temp_name()
        try:
            add_id = project_adds.start(self.db, account_id=account_id, plan_digest=plan["digest"], source_kind="init", repository_id=plan["repository_id"], path=checkout, parent_path=checkout,
                                        temp_name=temp, final_name=project_init.DOT_GIT)
        except project_adds.ProjectAddError:
            raise ConductorError("ADD_IN_PROGRESS: That project is already being added, or the add could not be recorded. Two adds of one project at once could lose one. Wait a moment and try again. Nothing was changed.") from None
        try:
            git = project_init.perform(descriptor, init_plan, include_secret=include, author_name=str(acc.account_by_id(self.db, account_id)["name"]), author_email=f"{account_id}@accounts.invalid",
                                       when=datetime.now(UTC), temp_name=temp, on_created=lambda dev, ino: project_adds.created(self.db, add_id, dev=dev, ino=ino),
                                       on_moved=lambda dev, ino: project_adds.moved(self.db, add_id, dev=dev, ino=ino))
        except BaseException as exc:
            words = str(exc)[:600] if isinstance(exc, (ConductorError, OSError)) else f"Setting up Git failed ({type(exc).__name__})."
            try:
                project_adds.abandoned(self.db, add_id, reason="setting up Git failed; what ForgeCommand had made was removed: " + words, **versions)
            except Exception:  # noqa: BLE001 - the original failure is the one to report; start-up recovery settles the row
                pass
            if isinstance(exc, (ConductorError, OSError)):
                raise ConductorError(words) from None
            raise
        journal = InitJournal(self.db, add_id=add_id, folder_fd=descriptor, path=checkout, git=git, account_id=account_id, actor=principal.principal_id, **versions)
        state = InitState(init_plan, git)
        try:
            return self._register(controller, principal, target, params, account_id, journal, state=state, own=add_id)
        except BaseException as exc:
            try:
                journal.undo("the project could not be registered after Git was set up: " + (str(exc)[:150] or type(exc).__name__))
            except Exception:  # noqa: BLE001 - recovery settles the row at the next start
                pass
            raise

    def _register(self, controller: Any, principal: Any, target: str, params: dict[str, Any], account_id: str, journal: Any, *, state: InitState | None = None, own: str | None = None,
                  setup: str | None = None, setup_state: SetupState | None = None) -> dict[str, Any]:
        def replan() -> dict[str, Any]:
            return build_plan(controller.settings, self.db, account_id=account_id, path=str(params["path"]), repository_id=target, credential_profile=params.get("credential_profile"), init=setup is None,
                              init_state=state, setup=setup, setup_state=setup_state, own_add_id=own, measure=False, hold=True)
        if journal is None:
            journal = Journal(self.db, account_id=account_id, actor=principal.principal_id, controller_version=_version(), policy_version=controller.policy.version)
        try:
            done = controller.add_planned_repository(params["plan_digest"], replan, actor=principal.principal_id, journal=journal)
        except ModelChangeRefusal as exc:
            raise ConductorError(_say(exc)) from None
        except (ConductorError, OSError, ValueError) as exc:
            raise ConductorError(str(exc)[:600]) from None
        return self._with_wish({"repository_id": target, "words": f"Added {target}. It is private to you until you share it. The running controller uses it from the next dispatch cycle.", "plan_digest": params["plan_digest"], **done}, params, principal, account_id)


def _version() -> str:
    from . import __version__
    return __version__
