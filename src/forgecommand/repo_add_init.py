"""``forgecommand repo add --init`` on a folder (for example /srv/example/shared/notes): H5 Option A at the command line (PX-1h-3b-v).

A folder with no ``.git`` is given Git by ``project_init`` (a ``main`` branch, a first commit, only ``.git`` written) and then registered as a local-only project through the
ordinary ``repo_register.build`` / ``apply`` (or, while the controller runs, through its control socket).

* The folder is opened from ``/`` one name at a time with no link followed, after the ordinary path checks, and no Git runs in it before the init.
* The plan digest binds the init plan, the file count and size, the project size cap, the folder's identity, the sorted list of secret-looking files to include, the registry as read,
  and the entry the init will produce.
* Confirmed with the controller stopped: under the controller lock, re-plan, perform, build, check the entry is the planned one, apply.  Running controller: the same without the lock
  (it guards the registry, not the folder), then the control socket.  A failure after the move removes the ``.git`` ForgeCommand made (only when it is still the one it made).
  An unknown outcome through the socket keeps the ``.git``: the project may be registered, and cleanup never destroys the only recoverable result.
"""
from __future__ import annotations

import argparse
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import model_change as mc
from . import operator_commands as oc
from . import project_add as pa
from . import project_init
from .config import Settings
from .errors import ConductorError
from .repo_register import (
    ADDED_LIVE,
    DIGEST,
    _absolute,
    _assemble,
    _hold_controller_lock,
    _no,
    add_through_controller,
    apply,
    build,
    check_live_path,
    control_socket_or_refuse,
    public,
    read_registry,
)

INIT_ACCOUNT_DOMAIN = "accounts.invalid"


@dataclass
class Prepared:
    folder_fd: int
    init_plan: project_init.InitPlan
    plan: dict[str, Any]
    include: tuple[str, ...]

    def close(self) -> None:
        os.close(self.folder_fd)


def _command(root: str, path: str, args: argparse.Namespace, *tail: str) -> str:
    text = f"forgecommand --root {root} repo add {path} --init"
    for flag, value in (("--id", args.repository_id), ("--policy-profile", args.policy_profile), ("--credential-profile", args.credential_profile), ("--provider", args.provider), ("--visibility", args.visibility)):
        if value:
            text += f" {flag} {value}"
    for name in sorted(set(args.include_secret or [])):
        text += f" --include-secret-looking {name}"
    return " ".join([text, *tail])


def prepare(settings: Settings, args: argparse.Namespace, path: str) -> Prepared:
    """Judge the folder and plan the init.  Returns the open folder descriptor (the caller closes it).  No Git runs in the folder."""
    check_live_path(settings, path)
    if os.path.normpath(path) != str(Path(path).resolve()):
        raise _no("PATH_NOT_ALLOWED", f"The path {path[:200]!r} is not the folder's real path.", "A link can be pointed somewhere else after it was checked.", "give the real path of the folder, with no link in any part of it.")
    checkout = Path(path).resolve()
    if os.path.lexists(checkout / project_init.DOT_GIT):
        raise _no("ALREADY_GIT", f"{checkout} already has a .git.", "--init sets up Git only in a folder that has none, and never touches an existing .git.", f"add it as it is: forgecommand --root {settings.root} repo add {checkout} --plan --visibility private.")
    if args.visibility not in ("public", "private", "internal"):
        raise _no("VISIBILITY", "Say whether the repository is public, private or internal (--visibility).", "The database and the publication checks rely on it, and it is not guessed.", "run again with --visibility private (or public, or internal).")
    try:
        descriptor = pa._open_folder("/", list(checkout.parts[1:]))
    except OSError:
        raise _no("FOLDER_CHANGED", "The folder could not be opened as it was when it was checked.", "ForgeCommand opens it without following any link so that it works in the folder it checked.", "check the folder and run this again.") from None
    try:
        details = os.fstat(descriptor)
        init_plan = project_init.plan(descriptor, cap_mib=int(settings.project_size_cap_mib))
        include = tuple(sorted(set(args.include_secret or [])))
        candidates = sorted(item.name for item in init_plan.secret_candidates)
        extra = [name for name in include if name not in candidates]
        if extra:
            raise _no("NOT_SECRET_CANDIDATE", f"{', '.join(repr(name[:200]) for name in extra)} is not one of the secret-looking files the plan lists.",
                      "Only a file ForgeCommand left out as secret-looking can be included; any other file is already in or deliberately out.",
                      "the secret-looking files here are: " + (", ".join(candidates) if candidates else "none") + ". Name one of them, or leave the flag out.")
        registry_path = Path(settings.registry)
        registry_read = read_registry(registry_path)
        proposal = {"provider": pa._local_provider(registry_read[1]), "remote_url": pa.LOCAL_ONLY_REMOTE, "authoritative_remote": "origin", "local_checkout": str(checkout),
                    "default_branch": "main", "network_requirement": "none", "integration_strategy": "change_request"}
        binding = {"init": {"policy": project_init.POLICY, "plan_digest": init_plan.digest, "count": init_plan.count, "bytes": init_plan.bytes, "cap_mib": init_plan.cap_mib,
                            "folder": [details.st_dev, details.st_ino], "include_secret": list(include)}}
        plan = _assemble(settings, proposal, local_only=True, registry_read=registry_read, repository_id=args.repository_id, policy_profile=args.policy_profile,
                         credential_profile=args.credential_profile, provider=args.provider, visibility=args.visibility, binding=binding)
        return Prepared(descriptor, init_plan, plan, include)
    except BaseException:
        os.close(descriptor)
        raise


def _author() -> tuple[str, str]:
    name = oc.os_actor()
    return name, f"{name}@{INIT_ACCOUNT_DOMAIN}"


def _leftover_words(path: str, moved: tuple[int, int], leftover: str | None) -> str:
    if leftover is None:
        return " ForgeCommand removed the .git it had made, so the folder is as it was."
    return (f" ForgeCommand set up Git in {path} but did not register the project, and the .git it made is still there (device {moved[0]}, inode {moved[1]}). {leftover} "
            "Look at it, and delete it only if it is the one ForgeCommand made.")


def _undo(prepared: Prepared, moved: tuple[int, int], exc: BaseException) -> BaseException | None:
    """Remove the ``.git`` this run made (only with the identity it moved in) and return the failure to raise, with what was left said in words; ``None`` re-raises the original."""
    try:
        leftover = project_init.remove_moved(prepared.folder_fd, moved)
    except Exception as failure:  # noqa: BLE001 - the words below say what to check
        leftover = f"ForgeCommand could not remove it ({type(failure).__name__})."
    tail = _leftover_words(prepared.plan["entry"]["local_checkout"], moved, leftover)
    if isinstance(exc, mc.ModelChangeRefusal):
        return mc.ModelChangeRefusal(exc.code, f"{exc}{tail}")
    if isinstance(exc, (ConductorError, OSError, ValueError)):
        return ConductorError(f"{str(exc)[:600]}{tail}")
    return None


def _perform(prepared: Prepared) -> tuple[int, int]:
    name, email = _author()
    return project_init.perform(prepared.folder_fd, prepared.init_plan, include_secret=frozenset(prepared.include), author_name=name, author_email=email, when=datetime.now(UTC))


def _post_plan(settings: Settings, args: argparse.Namespace, path: str, prepared: Prepared) -> dict[str, Any]:
    """The ordinary plan for the checkout the init made; its entry must be the entry that was planned."""
    post = build(settings, path=path, repository_id=args.repository_id, policy_profile=args.policy_profile, credential_profile=args.credential_profile, provider=args.provider, visibility=args.visibility)
    if post["entry"] != prepared.plan["entry"] or post["repository_id"] != prepared.plan["repository_id"]:
        raise _no("ENTRY_CHANGED", "The checkout ForgeCommand set up is not the one the plan described.", "The entry to register differs from the entry you confirmed.", "read the plan again and confirm again.")
    return post


def _stale(digest: str, prepared: Prepared) -> None:
    if digest != prepared.plan["digest"]:
        raise _no("PLAN_STALE", "That digest is not this change's digest.", "The folder, its files, the registry, the size limit or an input is not what the plan described, or this is a different command.", "make a new plan with --plan and read it again.")


def _unknown_words(root: str, path: str, args: argparse.Namespace, exc: mc.ModelChangeRefusal) -> mc.ModelChangeRefusal:
    plan_command = f"forgecommand --root {root} repo add {path} --plan --visibility {args.visibility}"
    return mc.ModelChangeRefusal(exc.code, f"{exc} ForgeCommand set up Git in {path} and kept that .git, because the project may be registered and cleanup never destroys the only recoverable result. "
                                           f"Check `forgecommand --root {root} repo list`; if the project is not there, run `{plan_command}` (the folder now has Git).")


def _confirm_stopped(settings: Settings, args: argparse.Namespace, path: str, digest: str, lock: Any) -> dict[str, Any]:
    with lock:
        prepared = prepare(settings, args, path)
        try:
            _stale(digest, prepared)
            moved = _perform(prepared)
            try:
                post = _post_plan(settings, args, path, prepared)
                from .intents import recorded_local_actor
                return {**apply(settings, post, actor=recorded_local_actor(Path(settings.database).parent)), "plan": prepared.plan}
            except BaseException as exc:
                replacement = _undo(prepared, moved, exc)
                if replacement is None:
                    raise
                raise replacement from None
        finally:
            prepared.close()


def _confirm_running(settings: Settings, args: argparse.Namespace, path: str, digest: str, socket_path: str) -> dict[str, Any]:
    root = str(settings.root)
    prepared = prepare(settings, args, path)
    try:
        _stale(digest, prepared)
        moved = _perform(prepared)
        try:
            post = _post_plan(settings, args, path, prepared)
            done = add_through_controller(socket_path, post, post["digest"])
        except mc.ModelChangeRefusal as exc:
            if exc.code == "OUTCOME_UNKNOWN":
                raise _unknown_words(root, path, args, exc) from None
            replacement = _undo(prepared, moved, exc)
            raise (replacement or exc) from None
        except BaseException as exc:
            replacement = _undo(prepared, moved, exc)
            if replacement is None:
                raise
            raise replacement from None
        return {**done, "plan": prepared.plan}
    finally:
        prepared.close()


def run(args: argparse.Namespace) -> int:
    from . import cli
    try:
        if args.include_secret and not args.init:
            raise _no("INIT_REQUIRED", "--include-secret-looking only applies with --init.", "It names files ForgeCommand would leave out of the first commit when it sets up Git.", "add --init, or leave the flag out.")
        settings = Settings.from_root(cli._root(args.root))
        root = str(cli._root(args.root))
        confirm = args.confirm.strip().lower() if args.confirm else None
        path = _absolute(args.path)
        if confirm is not None and not DIGEST.fullmatch(confirm):
            raise _no("DIGEST", "--confirm needs the 64-character digest that --plan printed.", "It binds the change to what you read.", "run the same command with --plan and copy the digest.")
        if confirm is None:
            prepared = prepare(settings, args, path)
            try:
                plan = prepared.plan
                ip = prepared.init_plan
                shown = {**public(plan), "init": {**ip.to_fact(), "cap_mib": ip.cap_mib, "include_secret": list(prepared.include), "git": "ForgeCommand will set up Git here: a main branch and a first commit, writing only .git"}}
                cli.emit({"status": "PLAN", **shown, "next": [f"Nothing was changed. To set up Git and register it run: {_command(root, path, args, '--confirm ' + plan['digest'])}",
                                                               "Secret-looking files are left out unless you name them with --include-secret-looking NAME. The controller can be running or stopped."]})
                return cli.EXIT_CONFIRMATION_REQUIRED
            finally:
                prepared.close()
        try:
            lock = _hold_controller_lock(settings)
        except mc.ModelChangeRefusal as refusal:
            if refusal.code != "CONTROLLER_RUNNING" or getattr(refusal, "holder_purpose", None) != "serve":
                raise
            socket_path = control_socket_or_refuse(settings, refusal)
            done = _confirm_running(settings, args, path, confirm, socket_path)
            via = ADDED_LIVE
        else:
            done = _confirm_stopped(settings, args, path, confirm, lock)
            via = "The controller reads the registry once when it starts: do this before its first start, or stop it first and start it again afterward."
        plan = done.pop("plan")
        cli.emit({"status": "ADDED", **public(plan), "git": "ForgeCommand set up Git in the folder (a main branch and a first commit) and registered it as a local-only project.", **done,
                  "next": [via, "Check it with: forgecommand repo list"]})
        return cli.EXIT_OK
    except mc.ModelChangeRefusal as exc:
        return cli._refuse(exc.code, exc)
    except (ConductorError, OSError, ValueError) as exc:
        return cli._refuse(cli._error_code(exc), str(exc))
