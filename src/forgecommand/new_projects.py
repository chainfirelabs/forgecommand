"""Creating a brand-new local project for a request (D-023, decision 4).

A request may ask for a project that does not exist yet.  The plan names one folder under the configured ``workspace_root``;
only confirming the plan creates it.  What this module does, and refuses to do:

* The folder name is ``[a-z0-9][a-z0-9-]{0,62}`` and is joined to the workspace root only after it passes; the result must
  resolve to a direct child of the (resolved) workspace root.  A name with a slash, a dot, or an escape is refused.
* An existing path of that name is refused, empty or not: ForgeCommand never adopts, merges into, or overwrites a folder.
* ``git init`` plus one empty initial commit on ``main`` is made with a fixed identity and a fixed timestamp, so the same plan
  always yields the same commit.  Planning is done against a scratch copy of that repository, and the real folder must come out
  with exactly the commit the plan was made against, or nothing is registered.
* There is no remote: ``remote_url`` is recorded as local only, so nothing can be pushed or published from the new project.
* If anything fails after the folder was created here, only that folder (which this call alone created) is removed.  A folder
  that was already there is never touched.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .errors import ConductorError
from .gitops import GitCoordinator
from .repositories import SUPPORTED_PROVIDERS, Repository

PROJECT_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
FOLDER_NAME = re.compile(r"^folder-[0-9a-f]{16}$")     # (FC-37.13b: the name of a person's imported folder; a person cannot choose it for a new project)
REPOSITORY_PREFIX = "local/"
FOLDER_REPOSITORY = re.compile(r"^local/folder-[0-9a-f]{16}$")      # (the id of the repository the controller makes from a person's own folder)
COMMIT_MESSAGE = "Start the project"
GIT_IDENTITY = ("ForgeCommand", "forgecommand@localhost")
_GIT_TIMEOUT = 60


def validate_name(name: Any, *, internal: bool = False) -> str:
    """The folder name of a new project.  ``internal`` is for the controller's own imports only: it accepts the reserved ``folder-<16 hex>`` shape that a person may never choose."""
    if not isinstance(name, str) or not PROJECT_NAME.fullmatch(name):
        raise ConductorError("A new project's folder name must be lowercase letters, digits and hyphens, start with a letter or digit, "
                             "and be at most 63 characters (for example my-notes). Choose another name.")
    if FOLDER_NAME.fullmatch(name) and not internal:
        raise ConductorError("A new project's folder name cannot be folder- followed by 16 letters and digits, because the controller names the projects it makes from a person's own folder that way. Choose another name.")
    return name


def repository_id(name: str, *, internal: bool = False) -> str:
    return REPOSITORY_PREFIX + validate_name(name, internal=internal)


def project_path(settings: Any, name: str, *, internal: bool = False) -> Path:
    """The folder a project of this name would occupy: a direct child of the resolved workspace root, or a refusal."""
    validate_name(name, internal=internal)
    root = settings.workspace_directory()
    candidate = root / name
    if candidate.resolve().parent != root:
        raise ConductorError(f"The folder for {name!r} would not be directly inside the projects folder {root}, so it was not created.")
    return candidate


def check_available(controller: Any, name: str) -> Path:
    """Refuse (with what to do) unless a project of this name can be created: the profile exists, the id is free, and the path is free."""
    settings = controller.settings
    path = project_path(settings, name)
    profile = settings.workspace_policy_profile
    if profile not in (controller.policy_body.get("profiles") or {}):
        raise ConductorError(f"New projects are registered with the operating-policy profile {profile!r}, which this controller does not define. "
                             "Run: forgecommand setup setting workspace_policy_profile --set PROFILE with a profile the controller defines (forgecommand setup setting list shows them), then try again.")
    if repository_id(name) in controller.registry.repositories:
        raise ConductorError(f"A repository named {repository_id(name)!r} is already registered. Choose another project name, or name that repository.")
    if os.path.lexists(path):
        raise ConductorError(f"{path} already exists, and ForgeCommand never uses or overwrites an existing folder for a new project. "
                             "Choose another name, or register that folder yourself and name it as the repository.")
    return path


def _git(path: Path, *args: str, when: str | None = None) -> str:
    """Git through the controller's hardened entry point: no setting is taken from the service's environment or a global configuration."""
    env = {"GIT_AUTHOR_NAME": GIT_IDENTITY[0], "GIT_AUTHOR_EMAIL": GIT_IDENTITY[1], "GIT_COMMITTER_NAME": GIT_IDENTITY[0], "GIT_COMMITTER_EMAIL": GIT_IDENTITY[1]}
    if when:
        env.update({"GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when})
    try:
        done = GitCoordinator().run_hardened(path, *args, extra_env=env, extra_config=(f"user.name={GIT_IDENTITY[0]}", f"user.email={GIT_IDENTITY[1]}"), timeout=_GIT_TIMEOUT)
    except (ConductorError, OSError, subprocess.SubprocessError) as exc:
        raise ConductorError("Git could not start the new project's repository, so nothing was created. Check that git is installed and the folder is writable.") from exc
    return done.stdout.decode("utf-8", errors="replace").strip()


def make_folder(path: Path) -> None:
    """Create ``path`` (mode 0755); fails if anything is already there, so a folder that existed is never initialised or reused."""
    try:
        os.mkdir(path, 0o755)
    except FileExistsError as exc:
        raise ConductorError(f"{path} already exists, and ForgeCommand never uses or overwrites an existing folder for a new project. Choose another name.") from exc
    except OSError as exc:
        raise ConductorError(f"The project folder {path} could not be created ({exc.strerror or type(exc).__name__}), so nothing was created.") from exc


def start_repository(path: Path, created_at: str) -> str:
    """``git init`` on ``main`` plus one empty commit stamped ``created_at`` in the empty folder ``path``; returns the commit."""
    try:
        GitCoordinator().run_hardened(path, "init", "-q", "-b", "main", timeout=_GIT_TIMEOUT)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ConductorError("Git could not start the new project's repository, so nothing was created. Check that git is installed and the folder is writable.") from exc
    _git(path, "commit", "-q", "--allow-empty", "-m", COMMIT_MESSAGE, when=created_at)
    return _git(path, "rev-parse", "HEAD")


def scratch_repository(scratch: Path, created_at: str) -> str:
    """The planning copy: an identical empty repository in a private scratch folder, so a plan can be made before anything is created."""
    scratch.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if scratch.exists():
        shutil.rmtree(scratch)
    make_folder(scratch)
    return start_repository(scratch, created_at)


def _provider(controller: Any) -> str:
    """The provider a local-only project is registered under: that of an existing repository, else the first the registry supports (no remote is ever contacted)."""
    return next((repo.provider for _id, repo in sorted(controller.registry.repositories.items())), SUPPORTED_PROVIDERS[0])


def prospective_repository(controller: Any, name: str, checkout: Path, *, internal: bool = False) -> Repository:
    """The registry entry the project will have, pointed at ``checkout`` (the scratch copy while planning).  ``internal`` is for the controller's own imports of a person's folder (the reserved name)."""
    return Repository(
        repository_id=repository_id(name, internal=internal), provider=_provider(controller), owner_or_namespace="local", remote_url="LOCAL_ONLY_PENDING_REVIEW",
        authoritative_remote="origin", local_checkout=checkout, default_branch="main", visibility="private", network_requirement="none",
        credential_profile="none", policy_profile=controller.settings.workspace_policy_profile, integration_strategy="change_request",
        publication_targets=())


def registry_entry(controller: Any, name: str, path: Path) -> dict[str, Any]:
    return {"provider": _provider(controller), "owner_or_namespace": "local", "remote_url": "LOCAL_ONLY_PENDING_REVIEW", "authoritative_remote": "origin",
            "local_checkout": str(path), "default_branch": "main", "visibility": "private", "network_requirement": "none", "credential_profile": "none",
            "policy_profile": controller.settings.workspace_policy_profile, "integration_strategy": "change_request", "publication_targets": []}


def _created_here(path: Path) -> bool:
    """True when the folder holds nothing but the repository this module just started (so removing it destroys nothing of anyone's)."""
    try:
        names = set(os.listdir(path))
    except OSError:
        return False
    return names <= {".git"}


def create_project(controller: Any, name: str, *, created_at: str, expected_base_sha: str, actor: str) -> dict[str, Any]:
    """Create the folder, start its repository, check it is the repository the plan was made against, and register it.

    Idempotent for a project this plan already created: when the folder and registration exist and the commit matches, nothing is
    redone.  Any failure removes only the folder this call created."""
    path = check_available(controller, name) if repository_id(name) not in controller.registry.repositories else project_path(controller.settings, name)
    registered = repository_id(name) in controller.registry.repositories
    if registered:
        # A previous confirmation created and registered it, then stopped before dispatching: accept only the exact repository it made.
        if not path.is_dir() or _git(path, "rev-parse", "HEAD") != expected_base_sha:
            raise ConductorError(f"{repository_id(name)!r} is registered but is not the project this plan created, so nothing was started. Choose another project name.")
        return {"name": name, "path": str(path), "repository_id": repository_id(name), "created": False, "base_sha": expected_base_sha}
    root = controller.settings.workspace_directory()
    root.mkdir(parents=True, exist_ok=True)
    make_folder(path)  # refuses a path that exists; from here on the folder is ours alone
    made = True
    try:
        base = start_repository(path, created_at)
        if base != expected_base_sha:
            raise ConductorError("The new project's first commit is not the one the plan was made against (the git on this machine changed), so nothing was started. Describe the request again.")
        controller.register_repository(repository_id(name), registry_entry(controller, name, path), actor=actor,
                                       reason=f"a confirmed request created the local project {name}")
    except BaseException:
        if made and path.is_dir() and not path.is_symlink() and _created_here(path):
            shutil.rmtree(path, ignore_errors=True)
        raise
    return {"name": name, "path": str(path), "repository_id": repository_id(name), "created": True, "base_sha": base}
