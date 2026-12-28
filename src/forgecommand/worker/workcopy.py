"""The worker's working copy and its bundles (Stage 18a, D-037).

The code flow, from the worker's side: the controller ships the exact base commit as a **bundle**; the worker checks it (one reference, no prerequisites, the commit the grant
named), fetches it with object checking on, hooks off and no credentials, and makes a working copy of exactly that commit.  When the agent is done, the worker makes **exactly one
commit** from the base to the agent's change (only the files the agent's own result lists, inside the task's write scope) and returns a bundle whose only prerequisite is the base.

A worker holds no git credentials and has no remote: nothing here talks to a git host.  Every Git call goes through the same hardened runner the controller uses (no hooks, no
system or user configuration, no prompts, no filter drivers).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Mapping, Sequence

from ..documents import REFERENCE_DIRECTORY, REFERENCE_PATH
from ..errors import ConductorError, ValidationFailure
from ..gitops import GitCoordinator, is_full_commit_sha
from ..result_transfer import TransferRejected, parse_bundle_header
from ..scope import scope_matches
from ..worker_protocol import MAX_SKILLS_BYTES
from . import reflink

CANDIDATE_REF = "refs/forgecommand/candidate"
BASE_REF = "refs/forgecommand/base"
MAX_PARTIAL_FILES = 500


class WorkCopyError(ConductorError):
    """The working copy could not be made or the bundle could not be trusted; the job is not run."""


_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_UNREADABLE_SKILLS = "The step's list of skills cannot be read, so it was not run."
_OTHER_SKILLS = "The skills sent with the job are not the ones its packet lists, so the job was not run."
_SKILL_MISMATCH = "A skill file sent with the job does not match its checksum or size, so the job was not run."
_SKILLS_TOO_LARGE = "The skills sent with the job are larger than this worker accepts, so the job was not run."


def skill_listing(capabilities: Any) -> list[dict[str, Any]]:
    """The skill files a packet's frozen ``capabilities`` block lists, as ``{path, digest, size_bytes}`` with the full path inside the working copy
    (``.forgecommand/skills/<id>/<package path>``).  Built here, not with ``skill_loading``, which pulls in controller modules.  The reference folder's writer checks every path before it
    writes anything (no ``..``, ``.``, empty parts, backslash or control characters, a valid skill id).  Raises ``WorkCopyError`` for a block that cannot be read."""
    from ..documents import SKILL_PATH
    if capabilities is None:
        return []
    skills = capabilities.get("skills") if isinstance(capabilities, Mapping) else None
    if skills is None:
        return []
    if not isinstance(skills, list):
        raise WorkCopyError(_UNREADABLE_SKILLS)
    listing: list[dict[str, Any]] = []
    for skill in skills:
        files = skill.get("files") if isinstance(skill, Mapping) else None
        if not isinstance(skill, Mapping) or not isinstance(skill.get("id"), str) or not isinstance(files, list) or not files:
            raise WorkCopyError(_UNREADABLE_SKILLS)
        for item in files:
            if (not isinstance(item, Mapping) or not isinstance(item.get("path"), str) or not isinstance(item.get("digest"), str) or _SHA256.fullmatch(item["digest"]) is None
                    or not isinstance(item.get("size_bytes"), int) or isinstance(item["size_bytes"], bool) or item["size_bytes"] < 0):
                raise WorkCopyError(_UNREADABLE_SKILLS)
            if "/" in skill["id"]:      # (the writer checks every part of every path, the id included, before it opens anything)
                raise WorkCopyError(_UNREADABLE_SKILLS)
            path = f"{SKILL_PATH}/{skill['id']}/{item['path']}"
            listing.append({"path": path, "digest": item["digest"], "size_bytes": item["size_bytes"]})
    if len({item["path"] for item in listing}) != len(listing):
        raise WorkCopyError(_UNREADABLE_SKILLS)
    if sum(item["size_bytes"] for item in listing) > MAX_SKILLS_BYTES:
        raise WorkCopyError(_SKILLS_TOO_LARGE)
    return listing


def _checked_documents(documents: Any, listing: Sequence[Mapping[str, Any]]) -> list[tuple[str, bytes]]:
    """The request's documents as ``(path, bytes)``, each checked against the packet's listing."""
    expected = {str(item["path"]): item for item in listing}
    files = documents.get("files") if isinstance(documents, Mapping) else None
    if not isinstance(files, list) or {str(item.get("path")) for item in files} != set(expected):
        raise WorkCopyError("The documents sent with the job are not the ones its packet lists, so the job was not run.")
    contents = {}
    for item in files:
        data = base64.b64decode(str(item["data"]), validate=True)
        if hashlib.sha256(data).hexdigest() != item["sha256"] or hashlib.sha256(data).hexdigest() != expected[str(item["path"])]["digest"] or len(data) != int(expected[str(item["path"])]["size_bytes"]):
            raise WorkCopyError("A document sent with the job does not match its checksum, so the job was not run.")
        contents[str(item["path"])] = data
    return [(path, contents[path]) for path in sorted(contents)]


def _checked_skills(skills: Any, listing: Sequence[Mapping[str, Any]]) -> list[tuple[str, bytes]]:
    """The skill files the controller sent, as ``(path, bytes)``: the set of paths equals the listing's, and each file's sha256 and size equal the input's and the packet's."""
    expected = {str(item["path"]): item for item in listing}
    files = skills.get("files") if isinstance(skills, Mapping) else None
    if not isinstance(files, list) or not all(isinstance(item, Mapping) and isinstance(item.get("path"), str) for item in files):
        raise WorkCopyError(_OTHER_SKILLS)
    paths = [item["path"] for item in files]
    if len(set(paths)) != len(paths) or set(paths) != set(expected):
        raise WorkCopyError(_OTHER_SKILLS)
    contents: list[tuple[str, bytes]] = []
    total = 0
    for item in files:
        frozen = expected[item["path"]]
        if not isinstance(item.get("data"), str) or not isinstance(item.get("sha256"), str):
            raise WorkCopyError(_SKILL_MISMATCH)
        if len(item["data"]) > 2 * MAX_SKILLS_BYTES:
            raise WorkCopyError(_SKILLS_TOO_LARGE)
        try:
            data = base64.b64decode(item["data"], validate=True)
        except (ValueError, TypeError) as exc:
            raise WorkCopyError(_SKILL_MISMATCH) from exc
        total += len(data)
        if total > MAX_SKILLS_BYTES:
            raise WorkCopyError(_SKILLS_TOO_LARGE)
        found = hashlib.sha256(data).hexdigest()
        size = item.get("bytes", len(data))
        if (found != item["sha256"] or found != frozen["digest"] or len(data) != frozen["size_bytes"]
                or isinstance(size, bool) or not isinstance(size, int) or size != len(data)):
            raise WorkCopyError(_SKILL_MISMATCH)
        contents.append((item["path"], data))
    return sorted(contents)


class WorkCopy:
    """One job's repository (a bare store) and its working copy (a linked worktree, exactly as the controller makes one)."""

    def __init__(self, directory: Path, git: GitCoordinator | None = None) -> None:
        self.directory = Path(directory)
        self.store = self.directory / "repo.git"
        self.work = self.directory / "work"
        self.git = git or GitCoordinator()
        self.materialize_failure: str | None = None      # why the last materialize() fell back (for the log and for tests)
        self.materialized = False      # set by materialize(): ``work`` was made by a reflink copy of a project cache snapshot and proved against the base (FC-PX-11 4a)
        self.from_cache = False      # set by the executor when the job's own store was already made as a clone of the project cache (before accept; see project_cache.CacheHold)

    # ---- making the copy
    def prepare(self, bundle: Path, base_sha: str) -> None:
        if not is_full_commit_sha(base_sha):
            raise WorkCopyError("The job's base commit is not an exact commit id, so it was not run.")
        if self.from_cache and self.materialized:
            # the working copy was made, copied from a snapshot and proved while the project lock was held; nothing is left to do but confirm it is the base
            if self.git.resolve(self.work, "HEAD") != base_sha:
                raise WorkCopyError("The working copy is not at the base commit, so the job was not run.")
            return
        if self.from_cache:
            # the store is a hard-linked clone of the project cache holding refs/forgecommand/base and nothing else; only the working copy is left to make
            if self.git.run_git(self.store, "rev-parse", "--verify", f"{BASE_REF}^{{commit}}", check=False) != base_sha:
                raise WorkCopyError("The base bundle does not hold the commit the job named, so the job was not run.")
            shutil.rmtree(self.work, ignore_errors=True)
            self._add_worktree(base_sha)
            return
        try:
            header = parse_bundle_header(bundle)
        except TransferRejected as exc:
            raise WorkCopyError(f"The base bundle is not one this worker accepts ({exc.detail or exc.code}), so the job was not run.") from None
        if header.prerequisites or len(header.refs) != 1 or header.refs[0][0] != base_sha:
            raise WorkCopyError("The base bundle must hold exactly the base commit and nothing it depends on, so the job was not run.")
        shutil.rmtree(self.store, ignore_errors=True)
        shutil.rmtree(self.work, ignore_errors=True)
        # the repository is made in the same object format as the commit it will hold (a 64-character commit id is a sha256 repository)
        format_name = "sha256" if len(base_sha) == 64 else "sha1"
        made = subprocess.run(["git", "init", "-q", "--bare", f"--object-format={format_name}", str(self.store)], capture_output=True,
                              env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_NO_LAZY_FETCH": "1"})
        if made.returncode != 0:
            raise WorkCopyError(f"This machine's git could not make a {format_name} repository for the job's {format_name} commits, so the job was not run.")
        fetched = self.git._run_hardened(
            self.store, "fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--no-auto-gc", "--", str(bundle), f"{header.refs[0][1]}:{BASE_REF}",
            check=False, extra_config=("transfer.fsckObjects=true", "fetch.fsckObjects=true", "receive.fsckObjects=true"), timeout=600)
        if fetched.returncode != 0:
            raise WorkCopyError("Git refused the base bundle's objects (" + fetched.stderr.decode("utf-8", "replace")[-160:].strip() + "), so the job was not run.")
        if self.git._git(self.store, "rev-parse", "--verify", f"{BASE_REF}^{{commit}}", check=False) != base_sha:
            raise WorkCopyError("The base bundle does not hold the commit the job named, so the job was not run.")
        self._add_worktree(base_sha)

    def _add_worktree(self, base_sha: str) -> None:
        added = self.git._run_hardened(self.store, "worktree", "add", "--detach", "-q", str(self.work), base_sha, check=False, timeout=600)
        if added.returncode != 0 or self.git.resolve(self.work, "HEAD") != base_sha:
            raise WorkCopyError("The working copy could not be made at the base commit, so the job was not run.")

    def materialize(self, snapshot: Path, base_sha: str, *, ioctl: reflink.Ioctl | None = None, hook: reflink.CopyHook | None = None) -> bool:
        """FC-PX-11 4a steps 1, 3, 4 and S6, in reflink mode, after the job store was cloned from the cache and while the project lock is still held: ``worktree add --no-checkout --detach``, the
        link-safe clone of every file and symlink of the snapshot into ``work``, then ``read-tree``, ``update-index --refresh``, ``diff-index --quiet`` and an empty ``status``.  Returns True when
        ``work`` is proved against the base.  On any failure ``work`` is deleted (and its registration pruned) and False is returned: the caller deletes the snapshot and ``prepare`` makes
        today's full checkout."""
        self.materialized, self.materialize_failure = False, None
        try:
            self._remove_work()
            added = self.git.run_hardened(self.store, "worktree", "add", "--no-checkout", "--detach", "-q", str(self.work), base_sha, check=False, timeout=600)
            if added.returncode != 0 or self.git.resolve(self.work, "HEAD") != base_sha:
                raise reflink.SnapshotCopyError("the working copy could not be registered")
            reflink.copy_tree(snapshot, self.work, ioctl=ioctl, hook=hook)
            git = self.git
            for step in (("read-tree", base_sha), ("update-index", "-q", "--refresh"), ("diff-index", "--quiet", base_sha)):
                done = git.run_hardened(self.work, *step, check=False, extra_config=("core.symlinks=true",), timeout=600)
                if done.returncode != 0:
                    raise reflink.SnapshotCopyError(f"the copy does not match the base ({step[0]})")
            shown = git.run_hardened(self.work, "status", "--porcelain=v1", "-z", "--untracked-files=all", check=False, timeout=600)
            if shown.returncode != 0 or shown.stdout:
                raise reflink.SnapshotCopyError("the copy differs from the base (status is not empty)")
        except (reflink.SnapshotCopyError, OSError, subprocess.SubprocessError, ConductorError) as exc:
            self.materialize_failure = str(exc) or type(exc).__name__
            self._remove_work()
            return False
        self.materialized = True
        return True

    def _remove_work(self) -> None:
        shutil.rmtree(self.work, ignore_errors=True)
        self.git.run_hardened(self.store, "worktree", "prune", check=False)      # (the registration of a deleted working copy would stop the next ``worktree add``)

    def object_format(self) -> str:
        found = self.git._git(self.work, "rev-parse", "--show-object-format", check=False)
        return found if found in ("sha1", "sha256") else "sha1"

    # ---- the request's documents (managed machines only)
    def place_documents(self, documents: Mapping[str, Any], listing: Sequence[Mapping[str, Any]]) -> None:
        """Write exactly the files the packet lists into the reference folder (read-only, ignored by version control), after checking each against its sha256."""
        from ..documents import Documents
        Documents.write_reference_files(self.work, self.git.info_exclude_path(self.work), _checked_documents(documents, listing))

    # ---- the step's assigned skills (RC-S2; the controller sends them only to a machine that reports the feature)
    def place_skills(self, skills: Any, listing: Sequence[Mapping[str, Any]], *, documents: Any = None, document_listing: Sequence[Mapping[str, Any]] = ()) -> None:
        """Write exactly the skill files ``listing`` names (see ``skill_listing``) under ``.forgecommand/skills/<id>/`` (read-only, ignored by version control), after checking each one's
        sha256 and size against the packet.  The reference folder is made in one pass, so the request's ``documents``, when the job has them, are checked and written in the same call.
        Raises ``WorkCopyError`` before anything is written when a file differs from the listing."""
        from ..documents import DocumentRefused, Documents
        contents = _checked_documents(documents, document_listing) if documents is not None else []
        skill_files = _checked_skills(skills, listing)
        try:
            Documents.write_reference_files(self.work, self.git.info_exclude_path(self.work), contents, skill_files)
        except DocumentRefused as exc:
            raise WorkCopyError(str(exc)) from exc

    # ---- the result
    def make_candidate(self, *, base_sha: str, changed_files: Sequence[str], allowed_scope: Sequence[str], message: str) -> tuple[str, str]:
        """The one commit from the base to the agent's change.  Raises ``ValidationFailure`` when the working copy is not exactly the change the agent's own result lists."""
        head = self.git.resolve(self.work, "HEAD")
        if head != base_sha and self.git._git(self.work, "rev-parse", "--verify", f"{head}^", check=False) == base_sha:
            # the candidate was already committed before this process stopped; use it if it is exactly the change that was listed
            names = self.git._git(self.work, "diff", "--name-only", "--no-renames", "--no-ext-diff", base_sha, head, check=False).split()
            if sorted(names) == sorted(changed_files):
                return head, self.git._git(self.work, "rev-parse", "--verify", f"{head}^{{tree}}")
        committed = self.git.finalize_controller_candidate(self.work, base_sha=base_sha, expected_paths=list(changed_files), allowed_scope=list(allowed_scope), message=message)
        tree = self.git._git(self.work, "rev-parse", "--verify", f"{committed.result_sha}^{{tree}}")
        return committed.result_sha, tree

    def make_partial(self, *, base_sha: str, allowed_scope: Sequence[str], message: str) -> tuple[str, str] | None:
        """Partial work as one commit on the base (what is changed, new or removed inside the write scope), or ``None`` when nothing was changed.  Files outside the scope are
        left out and are not part of what is handed over.  A candidate commit that already exists on the base is used as it is."""
        head = self.git.resolve(self.work, "HEAD")
        if head != base_sha:
            if self.git._git(self.work, "rev-parse", "--verify", f"{head}^", check=False) == base_sha:
                return head, self.git._git(self.work, "rev-parse", "--verify", f"{head}^{{tree}}")
            # (EXEC-04: commits that are not one candidate on the base are work that cannot be prepared, not "nothing changed": the caller keeps the working copy)
            raise ValidationFailure("the working copy's HEAD is neither the base nor one commit on it, so its partial work cannot be prepared")
        self.git._assert_finalization_configuration(self.work)
        raw = self.git._finalization_git(self.work, "status", "--porcelain=v1", "-z", "--untracked-files=all", raw=True)
        paths = self.git._nul_paths(raw, porcelain=True)      # (a status that cannot be read raises: the caller keeps the working copy)
        chosen = [path for path in paths if not path.startswith(REFERENCE_DIRECTORY + "/") and any(scope_matches(path, pattern) for pattern in allowed_scope)][:MAX_PARTIAL_FILES]
        if not chosen:
            return None
        self.git._finalization_git(self.work, "add", "-A", "--", *chosen)
        staged = self.git._nul_paths(self.git._finalization_git(self.work, "diff", "--cached", "--no-renames", "--no-ext-diff", "--name-only", "-z", raw=True), porcelain=False)
        if not staged:
            return None
        self.git._finalization_git(self.work, "commit", "--no-verify", "-q", "-m", message)
        head = self.git.resolve(self.work, "HEAD")
        return head, self.git._git(self.work, "rev-parse", "--verify", f"{head}^{{tree}}")

    def make_bundle(self, *, candidate_sha: str, base_sha: str, target: Path) -> tuple[str, int]:
        """A bundle with one reference (the candidate) whose only prerequisite is the base; returns its sha256 and size."""
        self.git._run_hardened(self.store, "update-ref", CANDIDATE_REF, candidate_sha)
        try:
            made = self.git._run_hardened(self.store, "bundle", "create", str(target), CANDIDATE_REF, f"^{base_sha}", check=False, timeout=600)
        finally:
            self.git._run_hardened(self.store, "update-ref", "-d", CANDIDATE_REF, check=False)
        if made.returncode != 0 or not target.is_file():
            raise WorkCopyError("The result could not be bundled (" + made.stderr.decode("utf-8", "replace")[-160:].strip() + ").")
        header = parse_bundle_header(target)
        if header.prerequisites != (base_sha,) or len(header.refs) != 1 or header.refs[0][0] != candidate_sha:
            target.unlink(missing_ok=True)
            raise WorkCopyError("The result bundle did not come out as one commit on the base commit.")
        os.chmod(target, 0o600)
        digest, size = hashlib.sha256(), 0
        with open(target, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
                size += len(chunk)
        return digest.hexdigest(), size

    def remove(self) -> None:
        shutil.rmtree(self.directory, ignore_errors=True)
