from __future__ import annotations

import hashlib
import json
import subprocess
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .database import Database
from .gitops import GitCoordinator


CONTEXT_SCHEMA_VERSION = "1.0"
CONTEXT_COLLECTION_LIMIT = 64


@dataclass(frozen=True)
class RepositoryContext:
    context_id: str
    repository_id: str
    base_sha: str
    digest: str
    summary: dict[str, Any]
    created_at: str
    stale_after: str
    schema_version: str = CONTEXT_SCHEMA_VERSION


def _canonical(value: dict[str, Any]) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _is_dirty(repository: Path) -> bool:
    return bool(GitCoordinator()._git(repository, "status", "--porcelain"))


def scan_repository(
    repository_id: str,
    repository: Path,
    default_ref: str,
    *,
    git: GitCoordinator | None = None,
    file_preview_limit: int = CONTEXT_COLLECTION_LIMIT,
    at_commit: str | None = None,
    project_line: dict[str, Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Return one bounded, content-free structural scan of a repository.

    With ``at_commit`` the scan lists that commit's own tree (never the index or the working copy), its base is that commit, ``dirty`` is recorded as false because a commit has no
    working copy, and ``scan_source`` names the source as ``commit``.  Without it nothing changes.  ``project_line`` (11q-2a, with ``at_commit``) records the line the commit is, so the plan made
    from this scan is bound to it through the context digest."""
    coordinator = git or GitCoordinator()
    base_sha = coordinator.resolve(repository, at_commit) if at_commit else coordinator.resolve_branch(repository, default_ref)
    tracked = tuple(sorted(coordinator.tracked_files_at(repository, base_sha) if at_commit else coordinator.tracked_files(repository)))
    top_levels = sorted({item.split("/", 1)[0] for item in tracked})
    suffixes = Counter(Path(item).suffix.lower() or "[none]" for item in tracked)
    landmarks = tuple(
        item for item in tracked
        if item in {"AGENTS.md", "README.md", "pyproject.toml", "package.json", "Cargo.toml", "go.mod"}
        or item.startswith(("docs/", "tests/", "test/", ".github/workflows/"))
    )
    preview_limit = max(0, min(file_preview_limit, CONTEXT_COLLECTION_LIMIT))
    suffix_counts = dict(sorted(suffixes.items())[:CONTEXT_COLLECTION_LIMIT])
    summary: dict[str, Any] = {
        "schema_version": CONTEXT_SCHEMA_VERSION,
        "repository_id": repository_id,
        "base_sha": base_sha,
        "dirty": False if at_commit else _is_dirty(repository),
        "tracked_file_count": len(tracked),
        "tracked_files_preview": list(tracked[:preview_limit]),
        "tracked_files_truncated": len(tracked) > preview_limit,
        "top_level_paths": top_levels[:CONTEXT_COLLECTION_LIMIT],
        "suffix_counts": suffix_counts,
        "landmark_paths": list(landmarks[:CONTEXT_COLLECTION_LIMIT]),
    }
    if at_commit:
        summary["scan_source"] = "commit"
        if project_line is not None:
            summary["project_line"] = project_line
    return base_sha, summary


def get_or_scan_context(
    db: Database,
    *,
    repository_id: str,
    repository: Path,
    default_ref: str,
    git: GitCoordinator | None = None,
    ttl_seconds: int = 300,
    now: datetime | None = None,
    at_commit: str | None = None,
    project_line: dict[str, Any] | None = None,
) -> RepositoryContext:
    observed = now or datetime.now(UTC)
    now_text = observed.isoformat(timespec="seconds")
    coordinator = git or GitCoordinator()
    base_sha = coordinator.resolve(repository, at_commit) if at_commit else coordinator.resolve_branch(repository, default_ref)
    current = db.query(
        """SELECT * FROM repository_contexts
           WHERE repository_id=? AND base_sha=? AND valid=1 AND stale_after>?
           ORDER BY created_at DESC LIMIT 1""",
        (repository_id, base_sha, now_text),
    )
    if current and (project_line is None or json.loads(current[0]["summary_json"]).get("project_line") == project_line):
        row = current[0]
        return RepositoryContext(
            context_id=row["context_id"], repository_id=row["repository_id"],
            base_sha=row["base_sha"], digest=row["digest"],
            summary=json.loads(row["summary_json"]), created_at=row["created_at"],
            stale_after=row["stale_after"], schema_version=row["schema_version"],
        )

    scanned_sha, summary = scan_repository(
        repository_id, repository, default_ref, git=coordinator, at_commit=at_commit, project_line=project_line,
    )
    canonical = _canonical(summary)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    context_id = f"context-{digest[:24]}"
    stale_after = (observed + timedelta(seconds=ttl_seconds)).isoformat(timespec="seconds")
    with db.transaction() as connection:
        connection.execute(
            "UPDATE repository_contexts SET valid=0 WHERE repository_id=? AND valid=1",
            (repository_id,),
        )
        connection.execute(
            """INSERT INTO repository_contexts
               (context_id,schema_version,repository_id,base_sha,digest,summary_json,
                created_at,stale_after,valid)
               VALUES(?,?,?,?,?,?,?,?,1)
               ON CONFLICT(context_id) DO UPDATE SET stale_after=excluded.stale_after,valid=1""",
            (
                context_id, CONTEXT_SCHEMA_VERSION, repository_id, scanned_sha, digest,
                canonical, now_text, stale_after,
            ),
        )
    return RepositoryContext(
        context_id, repository_id, scanned_sha, digest, summary, now_text, stale_after,
    )
