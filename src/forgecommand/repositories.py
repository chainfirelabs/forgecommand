from __future__ import annotations

import json
import shlex
import subprocess
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .config import load_object
from .gitops import GitCoordinator
from .errors import ConfigurationError


# The remote providers a registry entry may name (the first is the neutral default for a project that has no remote yet).
SUPPORTED_PROVIDERS = ("github", "gitlab")


@dataclass(frozen=True)
class Repository:
    repository_id: str
    provider: str
    owner_or_namespace: str
    remote_url: str
    authoritative_remote: str
    local_checkout: Path
    default_branch: str
    visibility: str
    network_requirement: str
    credential_profile: str
    policy_profile: str
    integration_strategy: str
    publication_targets: tuple[str, ...]


class RepositoryRegistry:
    def __init__(self, path: Path):
        body = load_object(path)
        if body.get("schema_version") != "1.0":
            raise ConfigurationError("unsupported repository registry schema_version")
        self.version = str(body.get("version", "unknown"))
        raw = body.get("repositories", {})
        if not isinstance(raw, dict):
            raise ConfigurationError("repositories must be an object")
        self.repositories = {key: self._parse(key, value) for key, value in raw.items()}

    @staticmethod
    def _parse(repository_id: str, value: dict[str, Any]) -> Repository:
        required = {
            "provider", "owner_or_namespace", "remote_url", "authoritative_remote",
            "local_checkout", "default_branch", "visibility", "network_requirement",
            "credential_profile", "policy_profile", "integration_strategy",
        }
        missing = required - value.keys()
        if missing:
            raise ConfigurationError(f"repository {repository_id} missing: {', '.join(sorted(missing))}")
        if value["provider"] not in SUPPORTED_PROVIDERS:
            raise ConfigurationError(f"repository {repository_id} has unsupported provider")
        return Repository(
            repository_id=repository_id,
            provider=value["provider"],
            owner_or_namespace=value["owner_or_namespace"],
            remote_url=value["remote_url"],
            authoritative_remote=value["authoritative_remote"],
            local_checkout=Path(value["local_checkout"]).expanduser().resolve(),
            default_branch=value["default_branch"],
            visibility=value["visibility"],
            network_requirement=value["network_requirement"],
            credential_profile=value["credential_profile"],
            policy_profile=value["policy_profile"],
            integration_strategy=value["integration_strategy"],
            publication_targets=tuple(value.get("publication_targets", [])),
        )

    def with_profiles(self, chosen: dict[str, str]) -> "RepositoryRegistry":
        """A copy in which each repository named in ``chosen`` uses that policy profile (the controller's newest assignment; the registry file itself is never rewritten)."""
        clone = object.__new__(RepositoryRegistry)
        clone.version = self.version
        clone.repositories = {name: (replace(repo, policy_profile=chosen[name]) if name in chosen and chosen[name] != repo.policy_profile else repo)
                              for name, repo in self.repositories.items()}
        return clone

    def get(self, repository_id: str) -> Repository:
        try:
            return self.repositories[repository_id]
        except KeyError as exc:
            raise ConfigurationError(f"unknown repository_id: {repository_id}") from exc


def _read_only_git(checkout: str | Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    """One question to the checkout through the hardened controller Git; the caller reads the exit code and the output."""
    return GitCoordinator()._run_hardened(Path(checkout), *args, check=False)


def local_default_branch_problem(checkout: str | Path, branch: str) -> str | None:
    """Plain-language problem when the checkout has no local default branch (or a tag or other ref shadows its name), else None.

    The controller bases work on the local branch, never on the remote-tracking
    ref, so a clone that has only ``origin/<branch>`` cannot be used yet.
    """
    git = GitCoordinator()
    def exists(ref: str) -> bool:
        return _read_only_git(checkout, "rev-parse", "--verify", "--quiet", ref + "^{commit}").returncode == 0
    if exists("refs/heads/" + branch):
        # A tag or other ref of the same short name would stand in for the branch, so it is refused here too (registration and doctor).
        return git.branch_shadow_problem(Path(checkout), branch)
    git_here = f"git -C {shlex.quote(str(checkout))}"
    create = f"{git_here} branch {shlex.quote(branch)} {shlex.quote('origin/' + branch)}"
    if branch.startswith("-"):       # a name that begins with a dash would be read as an option, so it is never put in a command
        advice = "its name begins with a dash, so no command is printed for it. Make a branch with another name the default branch of origin"
    elif exists("refs/remotes/origin/" + branch):
        advice = f"create it with: {create}"
    else:
        advice = f"fetch the remote and create it with: {git_here} fetch origin && {create}"
    return (f"The checkout {checkout} has no local branch named {branch!r}. ForgeCommand bases work on the local "
            f"default branch, so dispatch and verification would fail later. To fix it, {advice}")


def _has_no_commits(checkout: Path) -> bool:
    """True when neither HEAD, a local branch nor a branch of origin that the checkout knows has a commit."""
    if _read_only_git(checkout, "rev-parse", "--verify", "--quiet", "HEAD^{commit}").returncode == 0:
        return False
    listed = _read_only_git(checkout, "for-each-ref", "--count=1", "--format=%(refname)", "refs/heads/", "refs/remotes/origin/")
    return listed.returncode == 0 and not listed.stdout.strip()


def _no_commits_words(checkout: Path) -> str:
    return (f"The checkout {checkout} has no commits yet. ForgeCommand bases work on the default branch of 'origin', which needs at least one commit. "
            f"To fix it, make a first commit, push it (git -C {shlex.quote(str(checkout))} push -u origin HEAD), then try again.")


def plain_main_branch(branches: list[str] | tuple[str, ...]) -> str | None:
    """The branch of origin that can be named as the main line: the only one there is, or the only one with a usual main name.  A name that begins with a dash would
    be read as an option, so it is never one to put in a command."""
    usual = [name for name in ("main", "master") if name in branches]
    plain = list(branches) if len(branches) == 1 else usual
    return plain[0] if len(plain) == 1 and not plain[0].startswith("-") else None


def _default_branch_problem(checkout: Path, recorded: str | None) -> str:
    """Why origin's default branch cannot be used (``recorded`` is what refs/remotes/origin/HEAD names, None when it is not set) and the command that fixes it,
    chosen from the branches of origin the checkout already knows.  Nothing is asked of the remote."""
    if _has_no_commits(checkout):
        return _no_commits_words(checkout)
    prefix = "refs/remotes/origin/"
    listed = _read_only_git(checkout, "for-each-ref", "--format=%(refname)", prefix).stdout.decode("utf-8", errors="replace").splitlines()
    branches = [ref.removeprefix(prefix) for ref in listed if ref.startswith(prefix) and ref != prefix + "HEAD"]
    git_here = f"git -C {shlex.quote(str(checkout))}"
    if not branches:
        return (f"The checkout {checkout} sees no branch of 'origin': nothing has been pushed there from it or fetched. ForgeCommand bases work on the default "
                f"branch of 'origin'. To fix it, push your work ({git_here} push -u origin HEAD) or, if origin already has branches, fetch them "
                f"({git_here} fetch origin), then try again.")
    if recorded is None:
        problem = (f"The checkout {checkout} does not record the default branch of 'origin' (refs/remotes/origin/HEAD is not set). "
                   "ForgeCommand bases work on that branch.")
    else:
        problem = f"The checkout {checkout} records {recorded!r} as the default branch of 'origin', which is not one of its branches."
    plain = plain_main_branch(branches)
    if plain is not None:
        return (f"{problem} To fix it, run {git_here} remote set-head origin {shlex.quote(plain)}, then try again. If that is not the project's "
                "main line, name the right branch of origin instead.")
    return (f"{problem} This checkout knows several branches of origin and none is plainly the main one. To fix it, run {git_here} remote set-head origin --auto "
            f"(it asks the remote), or {git_here} remote set-head origin BRANCH with the project's main line ({git_here} branch -r lists them), then try again.")


def discover_repository(path: str | Path) -> dict[str, Any]:
    checkout = Path(path).expanduser().resolve()
    def git(*args: str) -> str:
        # Hardened controller Git environment: no hooks, no system/global config, no prompts.
        return GitCoordinator()._git(checkout, *args)
    remote_name = "origin"
    try:
        remote_url = git("remote", "get-url", remote_name)
    except subprocess.CalledProcessError:
        raise ConfigurationError(f"The checkout {checkout} has no remote named {remote_name!r}. ForgeCommand reads the repository's "
                                 "owner and default branch from it. To fix it, add the remote (git remote add origin URL), then run again.") from None
    try:
        default_ref = git("symbolic-ref", "--quiet", "refs/remotes/origin/HEAD")
    except subprocess.CalledProcessError:
        raise ConfigurationError(_default_branch_problem(checkout, None)) from None
    # Only the remote's prefix is removed: a default branch such as ``release/1.0`` keeps its whole name.
    prefix = f"refs/remotes/{remote_name}/"
    if not default_ref.startswith(prefix) or default_ref == prefix:
        raise ConfigurationError(_default_branch_problem(checkout, default_ref))
    default_branch = default_ref.removeprefix(prefix)
    problem = local_default_branch_problem(checkout, default_branch)
    if problem is not None:
        raise ConfigurationError(_no_commits_words(checkout) if _has_no_commits(checkout) else problem)
    host = remote_url
    if ":" in remote_url and "@" in remote_url:
        host = remote_url.split("@", 1)[1].split(":", 1)[0]
    elif "://" in remote_url:
        host = urlparse(remote_url).hostname or ""
    provider = "github" if host == "github.com" else "gitlab" if "gitlab" in host else "unknown"
    return {
        "provider": provider,
        "remote_url": remote_url,
        "authoritative_remote": remote_name,
        "local_checkout": str(checkout),
        "default_branch": default_branch,
        "network_requirement": "none",     # a private-network requirement is the operator's to state when reviewing the entry (REVIEW_REQUIRED below)
        "visibility": "unknown",
        "credential_profile": "REVIEW_REQUIRED",
        "policy_profile": "REVIEW_REQUIRED",
        "integration_strategy": "change_request",
        "review_required": True,
    }

