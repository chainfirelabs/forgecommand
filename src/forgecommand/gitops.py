from __future__ import annotations

import os
import posixpath
import re
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import config_refusals
from .errors import ConductorError, ConfigurationError, MergeConflict, StaleBaseFailure, ValidationFailure, WriteScopeViolation
from .documents import REFERENCE_DIRECTORY
from .scope import is_canonical_repo_path, scope_matches


_FULL_COMMIT_SHA = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")


class RepositoryConfigurationRefused(ValidationFailure):
    """The repository's own configuration names a program Git could run; ``names`` lists the refused settings."""

    def __init__(self, message: str, names: list[str]) -> None:
        super().__init__(message)
        self.names = list(names)


def is_full_commit_sha(value: object) -> bool:
    """True only for a complete lowercase hex object id (SHA-1 or SHA-256)."""
    return isinstance(value, str) and _FULL_COMMIT_SHA.fullmatch(value) is not None


def require_full_commit_sha(value: object, label: str) -> str:
    if not is_full_commit_sha(value):
        raise ValidationFailure(
            f"{label} must be a full lowercase hexadecimal commit SHA (40 or 64 characters), not a branch, tag, "
            "or abbreviated name; a movable name could point at unverified content. Report the exact commit SHA instead."
        )
    return str(value)


@dataclass(frozen=True)
class GitCandidate:
    base_sha: str
    result_sha: str
    changed_files: tuple[str, ...]


class GitCoordinator:
    MAX_REVIEW_DIFF_BYTES = 262_144
    _REVIEW_CONFIG = (
        "core.fsmonitor=false", "core.hooksPath=/dev/null", "core.attributesFile=/dev/null",
        "diff.external=false", "core.autocrlf=false", "core.safecrlf=true", "protocol.ext.allow=never",
    )
    _REVIEW_ENV = {
        "PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0", "GIT_NO_LAZY_FETCH": "1",
    }

    def _git(self, repo: Path, *args: str, check: bool = True) -> str:
        """Run Git under the hardened controller environment (F-019)."""
        completed = self._run_hardened(repo, *args, check=check)
        return completed.stdout.decode("utf-8", errors="replace").strip()

    def _run_hardened(
        self, repo: Path, *args: str, check: bool = True, extra_env: dict[str, str] | None = None,
        extra_config: tuple[str, ...] = (), timeout: float | None = None, input_bytes: bytes | None = None,
    ) -> "subprocess.CompletedProcess[bytes]":
        """Single entry point for controller Git: no hooks, system/global config,
        prompts, or attribute files; repository filter drivers are refused."""
        if args and args[0] in self._DRIVER_SUBCOMMANDS:
            self._refuse_repository_filters(repo)      # S2: judged again on the live configuration before Git can run a driver, filter or helper named there
        if args and args[0] in self._MERGE_SUBCOMMANDS:
            self._pin_conflict_marker_size(repo)
        env = dict(self._FINALIZATION_ENV)
        if extra_env:
            env.update(extra_env)
        config = (*self._FINALIZATION_CONFIG, *extra_config)
        return subprocess.run(
            ["git", "-C", str(repo), *sum((["-c", item] for item in config), []), *args],
            capture_output=True, env=env, check=check, timeout=timeout, input=input_bytes,
        )

    # Git steps that can run a configured program (checkout filters, merge drivers, text conversion, an external diff): each is refused first when the repository's own
    # configuration names one.  Registration refuses the same names (config_refusals.refused_config_names), but the file can change afterwards.
    _DRIVER_SUBCOMMANDS = frozenset({
        "checkout", "switch", "restore", "reset", "merge", "merge-tree", "cherry-pick", "rebase", "revert", "pull", "am", "apply", "stash", "worktree", "read-tree",
        "status", "update-index", "add", "commit", "diff", "show", "log", "format-patch", "archive", "blame", "grep", "bundle",
    })

    # Git steps that run the three-way merge code.  CVE-2026-105437: a committed .gitattributes with a huge conflict-marker-size can overflow a buffer in that code, so before
    # each of these runs the repository's own attribute file ($GIT_DIR/info/attributes, which Git reads above every .gitattributes) ends with the pin line below.
    _MERGE_SUBCOMMANDS = frozenset({"merge", "merge-tree", "cherry-pick", "rebase", "revert", "pull"})
    _CONFLICT_MARKER_PIN = b"* conflict-marker-size=7"

    def _pin_conflict_marker_size(self, repo: Path) -> None:
        """Make the last line of the repository's info/attributes ``* conflict-marker-size=7`` (Git's default), keeping every existing line.  The file is shared by every working
        copy of the repository and exists in a bare repository too, so a merge-tree run with no working copy is covered.  A link, or anything but a regular file, is refused."""
        # The shared Git folder, not --git-path: an absolute --git-path resolves links, so it would name a link's target instead of the link that must be refused.
        completed = self._run_hardened(repo, "rev-parse", "--path-format=absolute", "--git-common-dir", check=False)
        raw = completed.stdout.decode("utf-8", errors="replace").strip()
        if completed.returncode != 0 or not raw:
            raise RepositoryConfigurationRefused(
                f"controller refuses to merge in {repo}: Git could not name its attribute file (git rev-parse exited {completed.returncode}). Check that it is a readable Git checkout and retry.", [])
        path = Path(raw) / "info" / "attributes"
        refused = RepositoryConfigurationRefused(
            f"controller refuses to merge in {repo}: {path} must be a regular file (or absent) and its folder must not be a link, so the controller can pin the conflict-marker size there. "
            "Replace it with a regular file and retry.", [])
        if path.parent.is_symlink():
            raise refused
        try:
            path.parent.mkdir(exist_ok=True)
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o666)
        except OSError:
            raise refused from None
        with os.fdopen(fd, "r+b") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise refused
            content = handle.read()
            lines = [line.strip() for line in content.splitlines() if line.strip()]
            if lines and lines[-1] == self._CONFLICT_MARKER_PIN:
                return
            handle.write((b"\n" if content and not content.endswith(b"\n") else b"") + self._CONFLICT_MARKER_PIN + b"\n")

    def _refuse_repository_filters(self, repo: Path) -> None:
        """Refuse a repository configuration that names a program for Git to run (a filter, merge or diff driver, a text-conversion command, an ssh or fsmonitor command, a hooks path, an include)."""
        completed = self._run_hardened(repo, "config", "--local", "--list", "--name-only", check=False)
        if completed.returncode != 0:
            # Fail closed: a configuration that cannot be listed (unreadable, malformed, not a repository) is not known to be safe.
            reason = completed.stderr.decode("utf-8", errors="replace").strip().splitlines()[:1]
            raise RepositoryConfigurationRefused(
                f"controller refuses to run Git in {repo}: its configuration could not be read (git config exited {completed.returncode}"
                + (f": {reason[0][:200]}" if reason else "") + "). Check that it is a readable Git checkout and retry.",
                [],
            )
        unsafe = config_refusals.refused_config_names(completed.stdout.decode("utf-8", errors="replace").splitlines())
        if unsafe:
            raise RepositoryConfigurationRefused(
                "controller refuses repository configuration that could run helper programs or read other files during checkout, merge or diff: "
                + ", ".join(unsafe) + ". Remove those settings (git config --unset NAME) and retry.",
                list(unsafe),
            )

    def resolve(self, repo: Path, revision: str) -> str:
        return self._git(repo, "rev-parse", "--verify", f"{revision}^{{commit}}")

    def branch_shadow_problem(self, repo: Path, branch: str) -> str | None:
        """Plain-language problem when another ref has the branch's short name, else None.

        Git reads a short name as ``refs/<name>``, then ``refs/tags/<name>``, before ``refs/heads/<name>``, so such a ref would
        silently stand in for the branch in any command that names it (including the push command the person is given)."""
        def exists(ref: str) -> bool:
            return self._run_hardened(repo, "show-ref", "--verify", "--quiet", ref, check=False).returncode == 0
        if exists(f"refs/tags/{branch}"):
            return (f"The checkout {repo} has a tag named {branch!r} as well as the default branch {branch!r}, so Git could take the tag for the branch. "
                    f"ForgeCommand will not start, check or integrate work there until only the branch has that name. "
                    f"To fix it, rename the tag: git -C {repo} tag {branch}-tag refs/tags/{branch} && git -C {repo} tag -d {branch}, then run again.")
        if exists(f"refs/{branch}"):
            return (f"The checkout {repo} has a reference refs/{branch} with the same name as the default branch {branch!r}, so Git could take it for the branch. "
                    f"ForgeCommand will not start, check or integrate work there until only the branch has that name. "
                    f"To fix it, remove that reference: git -C {repo} update-ref -d refs/{branch}, then run again.")
        return None

    def resolve_branch(self, repo: Path, branch: str) -> str:
        """The commit at the local branch ``refs/heads/<branch>``, never a tag or other ref of the same short name; a name another ref shadows is refused."""
        problem = self.branch_shadow_problem(repo, branch)
        if problem is not None:
            raise ConfigurationError(problem)
        return self._git(repo, "rev-parse", "--verify", f"refs/heads/{branch}^{{commit}}")

    def validate_candidate(
        self, repo: Path, base_sha: str, result_sha: str, allowed_scope: list[str]
    ) -> GitCandidate:
        base = self.resolve(repo, base_sha)
        result = self.resolve(repo, result_sha)
        ancestor = self._run_hardened(repo, "merge-base", "--is-ancestor", base, result, check=False)
        if ancestor.returncode != 0:
            raise ValidationFailure("candidate commit does not descend from immutable base_sha")
        changed = self._scope_paths(repo, base, result)
        reference = [path for path in changed if path == REFERENCE_DIRECTORY or path.startswith(REFERENCE_DIRECTORY + "/")]
        if reference:
            # Stage 17c (D-036): that directory holds the request's reference documents.  A candidate never carries it, whatever its write scope says.
            raise WriteScopeViolation(
                f"candidate changed files in {REFERENCE_DIRECTORY}/, which holds the request's reference documents and the skills assigned to the task, and is never part of a change: {', '.join(reference[:4])}. "
                "Remove those files from the change and run it again.")
        self._refuse_links_into_reference_directory(repo, base, result)
        violations = [path for path in changed if not any(scope_matches(path, pattern) for pattern in allowed_scope)]
        if violations:
            raise WriteScopeViolation(
                f"candidate changed files outside allowed scope: {', '.join(violations)}"
            )
        return GitCandidate(base, result, changed)

    _FINALIZATION_CONFIG = (
        "core.fsmonitor=false", "core.hooksPath=/dev/null", "core.attributesFile=/dev/null",
        "diff.external=false", "core.autocrlf=false", "core.safecrlf=true", "protocol.ext.allow=never",
        "commit.gpgSign=false", "gc.auto=0", "status.renames=false",
    )
    _FINALIZATION_ENV = {
        "PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0", "GIT_ATTR_NOSYSTEM": "1", "GIT_NO_LAZY_FETCH": "1",
        # Candidate commits are controller-owned local evidence. Supply a
        # deterministic identity because global Git configuration is disabled
        # for this hardened path.
        "GIT_AUTHOR_NAME": "ForgeCommand",
        "GIT_AUTHOR_EMAIL": "forgecommand@localhost",
        "GIT_COMMITTER_NAME": "ForgeCommand",
        "GIT_COMMITTER_EMAIL": "forgecommand@localhost",
    }

    def _finalization_git(self, repo: Path, *args: str, raw: bool = False) -> str | bytes:
        """Run only non-extensible Git operations for candidate finalization."""
        completed = self._run_hardened(repo, *args)
        if raw:
            return completed.stdout
        try:
            return completed.stdout.decode("utf-8").strip()
        except UnicodeDecodeError as exc:
            raise ValidationFailure("controller finalization encountered a non-UTF-8 Git path") from exc

    def _scope_paths(self, repo: Path, base: str, result: str) -> tuple[str, ...]:
        """Every path touched between two commits, with renames split.

        Rename detection would report only the destination of a rename and hide
        the deleted source path from write-scope checks, so it is disabled.
        """
        return tuple(self._nul_paths(
            self._finalization_git(
                repo, "diff", "--no-renames", "--no-ext-diff", "--name-only", "-z", f"{base}..{result}", raw=True,
            ),
            porcelain=False,
        ))

    def _assert_finalization_configuration(self, repo: Path) -> None:
        """Refuse repository configuration capable of launching helpers.

        Querying config is deliberately performed before any status, index, or
        worktree operation.  The list is read with system/global config disabled.
        """
        configured = self._finalization_git(repo, "config", "--local", "--list", "--name-only")
        unsafe = config_refusals.refused_config_names(str(configured).splitlines())      # (the one matcher registration and every driver step use)
        if unsafe:
            raise ValidationFailure(
                "candidate finalization refuses repository executable Git configuration: " + ", ".join(unsafe)
            )

    @staticmethod
    def _nul_paths(raw: bytes, *, porcelain: bool, allow_reference_directory: bool = False) -> list[str]:
        entries = raw.split(b"\0")
        if entries[-1] != b"":
            raise ValidationFailure("controller received unterminated Git path data")
        paths: list[str] = []
        for entry in entries[:-1]:
            if porcelain:
                if len(entry) < 4:
                    raise ValidationFailure("controller could not parse candidate Git status")
                code, encoded_path = entry[:2], entry[3:]
                if code[:1] in {b"R", b"C", b"U"} or code[1:2] in {b"R", b"C", b"U"}:
                    raise ValidationFailure("candidate finalization does not support renamed or conflicted paths")
            else:
                encoded_path = entry
            try:
                path = encoded_path.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValidationFailure("candidate finalization refuses non-UTF-8 paths") from exc
            if not path or "\x00" in path:
                raise ValidationFailure("candidate finalization received an invalid path")
            if allow_reference_directory and porcelain and code == b"!!" and path == REFERENCE_DIRECTORY + "/":
                # Stage 17c: the request's reference documents sit in one *ignored directory* of the working copy.  Exactly that entry is set aside; an untracked or
                # modified ``.forgecommand`` of any other kind (a link, a file) is not, and what the directory holds is checked file by file (``Documents.verify_reference_files``).
                continue
            paths.append(path)
        return paths

    # Public names for the worker package (cross-module callers); the private names stay for existing callers.
    run_git = _git
    run_hardened = _run_hardened
    refuse_repository_filters = _refuse_repository_filters
    hardened_config = _FINALIZATION_CONFIG      # (the -c settings every controller Git call carries, for a caller that must run its own Git binary)

    def _validate_finalization_manifest(
        self, repo: Path, *, base_sha: str, expected_paths: list[str],
        allowed_scope: list[str],
    ) -> list[str]:
        """Validate the complete dirty worktree before controller staging."""
        if not expected_paths or any(
            not isinstance(path, str) or not path or Path(path).is_absolute()
            or ".." in Path(path).parts or path == ".git" or path.startswith(".git/")
            or not any(scope_matches(path, pattern) for pattern in allowed_scope)
            for path in expected_paths
        ):
            raise WriteScopeViolation("candidate-finalization manifest is outside immutable write scope")
        if len(set(expected_paths)) != len(expected_paths):
            raise ValidationFailure("candidate-finalization manifest contains duplicate paths")
        self._assert_finalization_configuration(repo)
        if self._finalization_git(repo, "rev-parse", "--verify", "HEAD^{commit}") != base_sha:
            raise StaleBaseFailure("candidate worktree HEAD no longer matches immutable base SHA")
        actual_paths = self._nul_paths(
            self._finalization_git(repo, "status", "--no-renames", "--porcelain=v1", "-z", "--untracked-files=all", raw=True),
            porcelain=True,
        )
        if sorted(actual_paths) != sorted(expected_paths):
            raise ValidationFailure("candidate worktree differs from the exact approved change manifest")
        for path in actual_paths:
            attribute = self._finalization_git(repo, "check-attr", "filter", "--", path)
            if not attribute.endswith(": filter: unspecified"):
                raise ValidationFailure("candidate finalization refuses Git filter attributes")
            self._assert_link_stays_in_scope(repo, path, allowed_scope)
        return actual_paths

    @staticmethod
    def _assert_link_stays_in_scope(repo: Path, path: str, allowed_scope: list[str]) -> None:
        """PX-1i r3 (I11r3): a symbolic link is committed as its own text, so that text must not carry a host path or point out of what the step may write.  An absolute target, or one that, resolved
        lexically from the link's own directory, leaves the repository or the write scope, refuses; an in-scope relative link is still committed as a link."""
        try:
            details = os.lstat(repo / path)
        except FileNotFoundError:
            return      # (a deletion: nothing is read from the working copy)
        if not stat.S_ISLNK(details.st_mode):
            return
        try:
            target = os.readlink(repo / path)
        except OSError as exc:
            raise ValidationFailure("candidate finalization could not read a symbolic link, so nothing was committed") from exc
        refusal = "candidate finalization refuses a symbolic link whose target is absolute or leaves the step's write scope (a host path would be committed as link text)"
        if not target or "\x00" in target or "\\" in target or target.startswith("/"):
            raise WriteScopeViolation(refusal)
        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
        if resolved in {".", ".."} or resolved.startswith("../") or not is_canonical_repo_path(resolved) or not any(scope_matches(resolved, pattern) for pattern in allowed_scope):
            raise WriteScopeViolation(refusal)

    def prepare_controller_candidate(
        self, repo: Path, *, base_sha: str, expected_paths: list[str], allowed_scope: list[str],
    ) -> str:
        """Stage one manifest and return the exact tree before any commit exists."""
        actual_paths = self._validate_finalization_manifest(
            repo, base_sha=base_sha, expected_paths=expected_paths, allowed_scope=allowed_scope,
        )
        # A path already removed from both the index and the working copy (the source of ``git mv``) is staged already; naming it to ``git add`` would fail.
        indexed = set(self._nul_paths(self._finalization_git(repo, "ls-files", "-z", "--", *actual_paths, raw=True), porcelain=False))
        to_stage = [path for path in actual_paths if path in indexed or os.path.lexists(repo / path)]
        try:
            if to_stage:
                self._finalization_git(repo, "add", "--", *to_stage)
        except subprocess.CalledProcessError as exc:
            raise ValidationFailure("controller could not stage exact candidate files") from exc
        staged = self._nul_paths(self._finalization_git(repo, "diff", "--cached", "--no-renames", "--no-ext-diff", "--name-only", "-z", raw=True), porcelain=False)
        if sorted(staged) != sorted(actual_paths):
            raise ValidationFailure("controller staging did not match exact candidate files")
        return str(self._finalization_git(repo, "write-tree"))

    def finalize_controller_candidate(
        self, repo: Path, *, base_sha: str, expected_paths: list[str],
        allowed_scope: list[str], message: str, expected_tree_sha: str | None = None,
    ) -> GitCandidate:
        """Commit only a durably prepared exact candidate tree."""
        if expected_tree_sha is None:
            expected_tree_sha = self.prepare_controller_candidate(
                repo, base_sha=base_sha, expected_paths=expected_paths, allowed_scope=allowed_scope,
            )
        else:
            actual_paths = self._validate_finalization_manifest(
                repo, base_sha=base_sha, expected_paths=expected_paths, allowed_scope=allowed_scope,
            )
            staged = self._nul_paths(
                self._finalization_git(repo, "diff", "--cached", "--no-renames", "--no-ext-diff", "--name-only", "-z", raw=True), porcelain=False,
            )
            if sorted(staged) != sorted(actual_paths):
                raise ValidationFailure("prepared controller staging does not match exact manifest")
            if self._finalization_git(repo, "write-tree") != expected_tree_sha:
                raise ValidationFailure("prepared controller tree does not match durable finalization intent")
        try:
            self._finalization_git(repo, "commit", "--no-verify", "-m", message)
        except subprocess.CalledProcessError as exc:
            raise ValidationFailure("controller could not commit exact candidate files") from exc
        result = str(self._finalization_git(repo, "rev-parse", "--verify", "HEAD^{commit}"))
        if self._finalization_git(repo, "rev-parse", "--verify", "HEAD^1") != base_sha:
            raise ValidationFailure("controller finalization created a non-linear candidate")
        if self._finalization_git(repo, "rev-parse", "--verify", "HEAD^{tree}") != expected_tree_sha:
            raise ValidationFailure("controller finalization commit tree does not match durable intent")
        changed = self._scope_paths(repo, base_sha, result)
        if sorted(changed) != sorted(expected_paths):
            raise ValidationFailure("controller candidate commit differs from exact approved manifest")
        violations = [path for path in changed if not any(scope_matches(path, pattern) for pattern in allowed_scope)]
        if violations:
            raise WriteScopeViolation("candidate commit exceeds immutable write scope")
        return GitCandidate(base_sha, result, changed)

    def reconcile_controller_candidate(
        self, repo: Path, *, base_sha: str, expected_paths: list[str], allowed_scope: list[str],
        expected_tree_sha: str | None, message: str | tuple[str, ...],
    ) -> GitCandidate | None:
        """Return exactly one previously-created finalization commit, if present.

        ``message`` may be a tuple of accepted subjects so a commit made before
        the ForgeCommand rebrand (READ_COMPATIBILITY) is still adopted exactly.
        """
        accepted_messages = (message,) if isinstance(message, str) else tuple(message)
        self._assert_finalization_configuration(repo)
        head = str(self._finalization_git(repo, "rev-parse", "--verify", "HEAD^{commit}"))
        if head == base_sha:
            return None
        if not expected_tree_sha:
            raise ValidationFailure("prepared finalization cannot adopt a candidate created before its tree was recorded")
        if self._finalization_git(repo, "rev-parse", "--verify", "HEAD^1") != base_sha:
            raise ValidationFailure("prepared finalization found an unowned candidate history")
        if self._finalization_git(repo, "rev-parse", "--verify", "HEAD^{tree}") != expected_tree_sha:
            raise ValidationFailure("prepared finalization commit tree does not match durable intent")
        if self._finalization_git(repo, "log", "-1", "--format=%s", "HEAD") not in accepted_messages:
            raise ValidationFailure("prepared finalization commit message does not match durable intent")
        if self._nul_paths(self._finalization_git(repo, "status", "--no-renames", "--porcelain=v1", "-z", "--untracked-files=all", raw=True), porcelain=True):
            raise ValidationFailure("prepared finalization found unexpected dirty worktree state")
        changed = self._scope_paths(repo, base_sha, head)
        if sorted(changed) != sorted(expected_paths) or any(
            not any(scope_matches(path, pattern) for pattern in allowed_scope) for path in changed
        ):
            raise ValidationFailure("prepared finalization commit does not match immutable manifest")
        return GitCandidate(base_sha, head, changed)

    def assert_no_change_candidate(self, repo: Path, *, base_sha: str) -> None:
        """Prove that a claimed no-change result has no candidate worktree state."""
        self._assert_finalization_configuration(repo)
        if self._finalization_git(repo, "rev-parse", "--verify", "HEAD^{commit}") != base_sha:
            raise StaleBaseFailure("no-change candidate HEAD does not match immutable base SHA")
        paths = self._nul_paths(
            self._finalization_git(
                repo, "status", "--no-renames", "--porcelain=v1", "-z", "--untracked-files=all", "--ignored=matching", raw=True,
            ),
            porcelain=True, allow_reference_directory=True,
        )
        if paths:
            raise ValidationFailure("no-change ResultPacket conflicts with dirty candidate worktree")

    def assert_clean_candidate(self, repo: Path, *, candidate_sha: str) -> None:
        """Prove the checked-out worktree is exactly the candidate: HEAD equals it and nothing is modified, untracked, or ignored.

        Required checks run in this worktree, so they must not run against state the candidate commit does not contain.
        """
        self._assert_finalization_configuration(repo)
        if self._finalization_git(repo, "rev-parse", "--verify", "HEAD^{commit}") != candidate_sha:
            raise ValidationFailure("candidate worktree HEAD does not match the candidate commit; checks were not run")
        paths = self._nul_paths(
            self._finalization_git(
                repo, "status", "--no-renames", "--porcelain=v1", "-z", "--untracked-files=all", "--ignored=matching", raw=True,
            ),
            porcelain=True, allow_reference_directory=True,
        )
        if paths:
            raise ValidationFailure("candidate worktree is not clean (modified, untracked, or ignored files exist); checks were not run")

    def assert_clean_worktree(self, repo: Path) -> None:
        """Prove nothing is modified, untracked, or ignored in a controller-owned worktree (any HEAD)."""
        self._assert_finalization_configuration(repo)
        paths = self._nul_paths(
            self._finalization_git(
                repo, "status", "--no-renames", "--porcelain=v1", "-z", "--untracked-files=all", "--ignored=matching", raw=True,
            ),
            porcelain=True,
        )
        if paths:
            raise ValidationFailure("integration worktree is not clean (modified, untracked, or ignored files exist)")

    def reset_integration_worktree(self, worktree: Path, *, expected_sha: str, new_head: str) -> None:
        """Move a controller-owned integration worktree and its branch to ``new_head`` (ECO-D-071 S4).

        Only for a worktree that is clean and sits exactly on ``expected_sha`` (the integration result just validated); anything else is refused and nothing changes.
        The candidate commit is untouched, so the recoverable result stays in Git."""
        require_full_commit_sha(expected_sha, "integration result")
        require_full_commit_sha(new_head, "new integration head")
        self.assert_clean_worktree(worktree)
        if self.resolve(worktree, "HEAD") != expected_sha:
            raise StaleBaseFailure("integration worktree is not at the validated integration result; it was not reset")
        self._finalization_git(worktree, "reset", "--hard", new_head)

    def adopt_integration_head(
        self, worktree: Path, *, candidate_base: str, candidate_sha: str, integration_head: str,
    ) -> str:
        """Adopt a previously made integration result only if it has exactly the shape the controller makes (FR-02).

        Fast-forward: ``HEAD == candidate_sha`` (only when the candidate was built on the integration head).
        Merge: exactly two parents, ``HEAD^1 == integration_head`` and ``HEAD^2 == candidate_sha``, and a tree
        equal to a fresh controller merge of the same two commits made under the hardened Git environment in a
        throwaway worktree.  The worktree must be clean.  Anything else (extra commits, other parents, a
        different tree, dirty files) is refused so unverified content never reaches review.
        """
        require_full_commit_sha(candidate_sha, "integration candidate")
        require_full_commit_sha(candidate_base, "integration candidate base")
        require_full_commit_sha(integration_head, "integration head")
        self.assert_clean_worktree(worktree)
        head = self.resolve(worktree, "HEAD")
        if candidate_base == integration_head:
            if head == candidate_sha and self.is_ancestor(worktree, integration_head, head):
                return head
        parents = str(self._finalization_git(worktree, "rev-list", "--parents", "-n", "1", head)).split()[1:]
        if parents != [integration_head, candidate_sha]:
            raise StaleBaseFailure(
                "persisted integration worktree is not the exact controller integration result; "
                "adopting it would include unverified commits"
            )
        actual_tree = str(self._finalization_git(worktree, "rev-parse", "--verify", "HEAD^{tree}"))
        self._refuse_repository_filters(worktree)
        scratch = Path(tempfile.mkdtemp(prefix=".adopt-", dir=worktree.parent))
        probe = scratch / "merge"
        try:
            self._finalization_git(worktree, "worktree", "add", "--detach", str(probe), integration_head)
            merged = self._run_hardened(
                probe, "merge", "--no-verify", "--no-ff", "--no-edit", candidate_sha, check=False,
            )
            if merged.returncode != 0:
                raise MergeConflict("persisted integration result cannot be reproduced by a fresh controller merge")
            expected_tree = str(self._finalization_git(probe, "rev-parse", "--verify", "HEAD^{tree}"))
        finally:
            self._run_hardened(worktree, "worktree", "remove", "--force", str(probe), check=False)
            self._run_hardened(worktree, "worktree", "prune", check=False)
            shutil.rmtree(scratch, ignore_errors=True)
        if actual_tree != expected_tree:
            raise StaleBaseFailure(
                "persisted integration result tree differs from a fresh controller merge of the verified candidate"
            )
        return head

    @staticmethod
    def branch_name(task_id: str, attempt_number: int) -> str:
        safe = "".join(char if char.isalnum() or char in "-_" else "-" for char in task_id)
        return f"agent/{safe}/attempt-{attempt_number}"

    @staticmethod
    def integration_branch_name(repository_id: str, task_id: str, attempt_number: int) -> str:
        repo = "".join(char if char.isalnum() or char in "-_" else "-" for char in repository_id)
        task = "".join(char if char.isalnum() or char in "-_" else "-" for char in task_id)
        return f"forgecommand-integration/{repo}/{task}/attempt-{attempt_number}"

    def _refuse_links_into_reference_directory(self, repo: Path, base: str, result: str) -> None:
        """Stage 17c: a candidate may not add a symbolic link whose target is the reference directory or anything inside it (it would put the request's documents in the change)."""
        raw = self._finalization_git(repo, "diff", "--no-renames", "--no-ext-diff", "--raw", "-z", f"{base}..{result}", raw=True)
        fields = raw.split(b"\0")
        index = 0
        while index + 1 < len(fields):
            meta, path = fields[index], fields[index + 1]
            index += 2
            parts = meta.lstrip(b":").split()
            if len(parts) >= 5 and parts[1] == b"120000":
                try:
                    target = self._finalization_git(repo, "cat-file", "blob", parts[3].decode("ascii"))
                except (ConductorError, ValueError):
                    raise ValidationFailure("candidate finalization could not read a symbolic link in the change") from None
                resolved = posixpath.normpath(posixpath.join(posixpath.dirname(path.decode("utf-8", "replace")), target))
                absolute = target.startswith("/") and f"/{REFERENCE_DIRECTORY}/" in (target.rstrip("/") + "/")
                if absolute or resolved == REFERENCE_DIRECTORY or resolved.startswith(REFERENCE_DIRECTORY + "/"):
                    raise WriteScopeViolation(
                        f"candidate adds a link ({path.decode('utf-8', 'replace')[:120]}) that points into {REFERENCE_DIRECTORY}/, which holds the request's reference documents and the skills assigned to the task. "
                        "Remove the link from the change and run it again.")

    def info_exclude_path(self, worktree: Path) -> Path:
        """The file that holds a working copy's local ignore rules (shared by every working copy of the repository, as the version-control tool defines it)."""
        raw = self._git(worktree, "rev-parse", "--git-path", "info/exclude")
        path = Path(raw)
        return path if path.is_absolute() else (Path(worktree) / path)

    def combine_commits(self, repo: Path, commits: list[str], *, message: str) -> str:
        """One commit that holds the changes of several commits (D-042), made by the controller with Git's own merge machinery and without touching any branch, any working copy or the
        index: only new objects are written, and nothing refers to the result until a step starts from it (Git keeps unreferenced objects for its grace period, two weeks by default, so a step that starts soon after is safe; this needs Git 2.38 or newer).  A commit already contained in another is skipped.  A conflict
        raises ``MergeConflict`` naming the files that cannot be combined; nothing is left behind but unreferenced objects."""
        require = [require_full_commit_sha(commit, "commit to combine") for commit in commits]
        if not require:
            raise ConductorError("there is no commit to combine")
        self._refuse_repository_filters(repo)   # the merge machinery must not run a repository's own filters or drivers, as for any integration
        current = require[0]
        for other in require[1:]:
            if other == current or self.is_ancestor(repo, other, current):
                continue
            if self.is_ancestor(repo, current, other):
                current = other
                continue
            merged = self._run_hardened(repo, "merge-tree", "--write-tree", "--name-only", "--no-messages", current, other, check=False)
            lines = merged.stdout.decode("utf-8", errors="replace").splitlines()
            if merged.returncode == 1:
                names = [line for line in lines[1:] if line.strip()][:8]
                raise MergeConflict("these approved changes cannot be combined: " + (", ".join(names) if names else "their files conflict"))
            if merged.returncode == 129:
                raise ConductorError("the approved changes could not be combined because this computer's Git is too old: combining needs Git 2.38 or newer (`git --version` shows yours). "
                                     "Update it, or merge the earlier step into the main branch yourself and run this step again.")
            if merged.returncode != 0 or not lines or not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", lines[0].strip()):
                raise ConductorError("the approved changes could not be combined (Git could not merge them)")
            current = self._git(repo, "commit-tree", lines[0].strip(), "-p", current, "-p", other, "-m", message)
        return current

    def create_worktree(self, repo: Path, path: Path, branch: str, base_sha: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._refuse_repository_filters(repo)
        self._git(repo, "worktree", "add", "-b", branch, str(path), base_sha)

    def worktree_registrations(self, repo: Path) -> dict[str, str]:
        """Every working copy the repository has registered: resolved path -> branch name ("" when detached or bare)."""
        raw = self._run_hardened(repo, "worktree", "list", "--porcelain").stdout.decode("utf-8", errors="replace")
        registered: dict[str, str] = {}
        current: str | None = None
        for line in raw.splitlines():
            if line.startswith("worktree "):
                current = os.path.realpath(line[len("worktree "):])
                registered[current] = ""
            elif line.startswith("branch ") and current is not None:
                ref = line[len("branch "):]
                registered[current] = ref[len("refs/heads/"):] if ref.startswith("refs/heads/") else ref
        return registered

    def untouched_worktree_verdict(self, repo: Path, path: Path, branch: str, base_sha: str) -> tuple[str, str]:
        """Judge what a failed or interrupted dispatch left for an attempt: ``("ABSENT", "")``, ``("UNTOUCHED", "")`` (the branch still sits on the base commit and the
        path is this repository's registered working copy of it, so no worker ever changed it) or ``("UNSAFE", why)``.  Read-only."""
        require_full_commit_sha(base_sha, "base commit")
        has_branch = self.branch_exists(repo, branch)
        tip = self.resolve(repo, f"refs/heads/{branch}") if has_branch else None
        present = path.exists() or path.is_symlink()
        resolved = os.path.realpath(path)
        registered = self.worktree_registrations(repo)
        if not has_branch and not present and resolved not in registered:
            return "ABSENT", ""
        if has_branch and tip != base_sha:
            return "UNSAFE", f"branch {branch} is at {str(tip)[:12]}, not at the task's base commit {base_sha[:12]}, so it may hold work"
        if path.is_symlink():
            return "UNSAFE", f"{path} is a link"
        if present:
            if not has_branch:
                return "UNSAFE", f"{path} exists but branch {branch} does not"
            if registered.get(resolved) != branch:
                return "UNSAFE", f"{path} exists but is not this repository's working copy of branch {branch}"
            dirty = self._run_hardened(path, "status", "--porcelain", "--untracked-files=all", check=False)
            if dirty.returncode != 0 or dirty.stdout.strip():
                return "UNSAFE", f"{path} has changes that were never committed, so it may hold work"
        elif resolved in registered:
            return "UNSAFE", f"Git still lists {path} as a working copy but the folder is gone"
        return "UNTOUCHED", ""

    def remove_untouched_worktree(self, repo: Path, path: Path, branch: str, base_sha: str, *, root: Path) -> bool:
        """Remove the working copy and branch of a dispatch that never reached a worker, only when both still match the base commit exactly and the path is inside ``root``.
        Returns True when something was removed; raises ``ConductorError`` (removing nothing) when the leftover is not provably untouched."""
        root_resolved = Path(os.path.realpath(root))
        target = Path(os.path.realpath(path))
        if target == root_resolved or root_resolved not in target.parents:
            raise ConductorError(f"refusing to remove {path}: it is outside the controller's working-copy folder {root}")
        verdict, why = self.untouched_worktree_verdict(repo, path, branch, base_sha)
        if verdict == "ABSENT":
            return False
        if verdict != "UNTOUCHED":
            raise ConductorError(why)
        try:
            if path.exists():
                self._run_hardened(repo, "worktree", "remove", "--force", str(path))   # --force only here: nothing ran in it, so any files are the controller's own (reference files)
            if self.branch_exists(repo, branch):
                self._run_hardened(repo, "update-ref", "-d", f"refs/heads/{branch}", base_sha)   # compare-and-delete: only while the branch is still on the base commit
        except subprocess.CalledProcessError as exc:
            detail = (exc.stderr or b"").decode("utf-8", errors="replace").strip()[-300:]
            raise ConductorError(f"Git could not remove {path} or branch {branch}: {detail or 'no detail given'}") from exc
        return True

    def integrate_candidate(
        self,
        worktree: Path,
        *,
        candidate_base: str,
        candidate_sha: str,
        integration_head: str,
    ) -> str:
        require_full_commit_sha(candidate_sha, "integration candidate")
        require_full_commit_sha(candidate_base, "integration candidate base")
        require_full_commit_sha(integration_head, "integration head")
        current = self.resolve(worktree, "HEAD")
        if current != integration_head:
            raise StaleBaseFailure("integration worktree does not match expected repository head")
        if candidate_sha == candidate_base:
            return current
        self._refuse_repository_filters(worktree)
        if candidate_base == integration_head:
            completed = self._run_hardened(worktree, "merge", "--no-verify", "--ff-only", candidate_sha, check=False)
        else:
            completed = self._run_hardened(
                worktree, "merge", "--no-verify", "--no-ff", "--no-edit", candidate_sha, check=False,
            )
        if completed.returncode != 0:
            evidence = (completed.stdout + completed.stderr).decode("utf-8", errors="replace")[-4000:].strip()
            raise MergeConflict(f"candidate integration failed: {evidence}")
        return self.resolve(worktree, "HEAD")

    def changed_files(self, repo: Path, base_sha: str, result_sha: str) -> tuple[str, ...]:
        return self._scope_paths(repo, self.resolve(repo, base_sha), self.resolve(repo, result_sha))

    def diff_text(self, repo: Path, base_sha: str, result_sha: str) -> str:
        return self._git(repo, "diff", "--no-ext-diff", "--unified=3", f"{base_sha}..{result_sha}")

    def review_diff_bytes(self, repo: Path, base_sha: str, result_sha: str) -> bytes:
        """Return one bounded, non-extensible controller-owned candidate diff.

        This is review evidence, not a worker claim: both revisions are
        controller-verified commit IDs and Git is stripped of external diff,
        textconv, hooks, global config, and prompts.
        """
        argv = [
            "git", "-C", str(repo),
            *sum((["-c", item] for item in self._REVIEW_CONFIG), []),
            "diff", "--no-ext-diff", "--no-textconv", "--unified=3",
            f"{base_sha}..{result_sha}",
        ]
        try:
            completed = subprocess.run(
                argv, capture_output=True, env=self._REVIEW_ENV,
                check=True, timeout=10,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ConductorError("controller could not generate a safe candidate diff") from exc
        if len(completed.stdout) > self.MAX_REVIEW_DIFF_BYTES:
            raise ConductorError("candidate diff exceeds the controller review-evidence bound")
        return completed.stdout

    def numstat(self, repo: Path, base_sha: str, result_sha: str) -> dict[str, tuple[int | None, int | None]]:
        """Added and removed line counts per path between two controller-recorded commits (``None`` for binary files).

        Read-only and hardened exactly like :meth:`review_diff_bytes`: no external diff, textconv, hooks, global
        config, or prompts.  Paths are NUL-delimited, so no name can be confused with a count.
        """
        argv = [
            "git", "-C", str(repo), *sum((["-c", item] for item in self._REVIEW_CONFIG), []),
            "diff", "--numstat", "-z", "--no-renames", "--no-ext-diff", "--no-textconv", f"{base_sha}..{result_sha}",
        ]
        try:
            completed = subprocess.run(argv, capture_output=True, env=self._REVIEW_ENV, check=True, timeout=10)
        except (OSError, subprocess.SubprocessError) as exc:
            raise ConductorError("controller could not count the changed lines safely") from exc
        counts: dict[str, tuple[int | None, int | None]] = {}
        for record in completed.stdout.decode("utf-8", errors="replace").split("\0"):
            parts = record.split("\t", 2)
            if len(parts) != 3:
                continue
            added, removed, path = parts
            counts[path] = (int(added) if added.isdigit() else None, int(removed) if removed.isdigit() else None)
        return counts

    def tracked_files(self, repo: Path) -> tuple[str, ...]:
        return tuple(filter(None, self._git(repo, "ls-files").splitlines()))

    def worktree_snapshot(self, worktree: Path) -> dict[str, str]:
        return {
            "head_sha": self.resolve(worktree, "HEAD"),
            "status_porcelain": self._git(worktree, "status", "--porcelain"),
            "unstaged_diffstat": self._git(worktree, "diff", "--stat"),
            "staged_diffstat": self._git(worktree, "diff", "--cached", "--stat"),
        }

    def is_ancestor(self, repo: Path, ancestor: str, descendant: str) -> bool:
        completed = self._run_hardened(repo, "merge-base", "--is-ancestor", ancestor, descendant, check=False)
        return completed.returncode == 0

    def has_commit(self, repo: Path, commit: str) -> bool:
        """True when the repository holds ``commit`` as a commit object (a name that is not a full commit id is never found)."""
        if not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", commit or ""):
            return False
        return self._run_hardened(repo, "cat-file", "-e", f"{commit}^{{commit}}", check=False).returncode == 0

    def tracked_files_at(self, repo: Path, commit: str) -> tuple[str, ...]:
        """The paths in the tree of ``commit`` itself (``git ls-tree -r --name-only``), never the index or the working copy."""
        full = require_full_commit_sha(self.resolve(repo, commit), "commit to list")
        raw = self._run_hardened(repo, "ls-tree", "-r", "--name-only", "-z", full).stdout
        return tuple(item for item in raw.decode("utf-8", errors="replace").split("\0") if item)

    LINE_REF_PREFIX = "refs/forgecommand/lines/"

    def _line_ref(self, digest: str) -> str:
        if not re.fullmatch(r"[0-9a-f]{64}", digest or ""):
            raise ConductorError("a project line reference is named by the 64 hexadecimal characters of its digest")
        return self.LINE_REF_PREFIX + digest

    def read_line_ref(self, repo: Path, digest: str) -> str | None:
        """The commit the controller-owned reference of a project line names, or ``None`` when there is none."""
        completed = self._run_hardened(repo, "rev-parse", "--verify", "--quiet", f"{self._line_ref(digest)}^{{commit}}", check=False)
        return completed.stdout.decode().strip() if completed.returncode == 0 else None

    def write_line_ref(self, repo: Path, digest: str, commit: str) -> str:
        """Keep ``commit`` reachable through ``refs/forgecommand/lines/<digest>`` so that Git's garbage collection cannot remove it.  The reference is only ever created: when it already
        exists its commit wins and is returned (a plan may already be bound to it), and a reference naming a commit that is gone is refused with words.  A reflog is kept so that the
        reference's age can be read."""
        full = require_full_commit_sha(commit, "project line commit")
        ref = self._line_ref(digest)
        existing = self.read_line_ref(repo, digest)
        if existing is not None:
            return existing
        completed = self._run_hardened(repo, "update-ref", "--create-reflog", "-m", "ForgeCommand project line", ref, full, "", check=False)
        if completed.returncode != 0:
            raced = self.read_line_ref(repo, digest)
            if raced is not None:
                return raced
            raise ConductorError("the controller could not keep the project's combined commit in the repository (Git refused to write its reference)")
        return full

    def list_line_refs(self, repo: Path) -> list[tuple[str, str, float | None]]:
        """``(digest, commit, created at as seconds since the epoch or None when unknown)`` of every controller-owned project line reference."""
        listing = self._git(repo, "for-each-ref", "--format=%(refname) %(objectname)", self.LINE_REF_PREFIX)
        out: list[tuple[str, str, float | None]] = []
        for line in listing.splitlines():
            ref, _, commit = line.partition(" ")
            digest = ref[len(self.LINE_REF_PREFIX):]
            if not re.fullmatch(r"[0-9a-f]{64}", digest) or not commit:
                continue
            stamp = self._run_hardened(repo, "log", "-g", "-1", "--format=%ct", ref, check=False)
            text = stamp.stdout.decode().strip()
            out.append((digest, commit, float(text) if stamp.returncode == 0 and text.isdigit() else None))
        return out

    def delete_line_ref(self, repo: Path, digest: str, commit: str) -> None:
        """Remove a project line reference, only while it still names ``commit``."""
        self._run_hardened(repo, "update-ref", "-d", self._line_ref(digest), require_full_commit_sha(commit, "project line commit"))

    def branch_exists(self, repo: Path, branch: str) -> bool:
        completed = self._run_hardened(repo, "show-ref", "--verify", "--quiet", f"refs/heads/{branch}", check=False)
        return completed.returncode == 0

    def stale_base(self, base_sha: str, integration_head: str) -> bool:
        return base_sha != integration_head
