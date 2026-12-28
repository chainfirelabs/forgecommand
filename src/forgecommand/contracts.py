from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from .errors import ConfigurationError


TASK_BRIEF_VERSION = "1.0"
_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_LIST_FIELDS = (
    "acceptance_criteria",
    "non_goals",
    "context_sources",
    "documentation_references",
    "asset_references",
    "open_questions",
    "requested_write_scope",
    "requested_checks",
)


def _string_list(value: Any, field: str) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not isinstance(item, str) or not item.strip() for item in value):
        raise ConfigurationError(f"TaskBrief.{field} must be an array of non-empty strings")
    return tuple(item.strip() for item in value)


@dataclass(frozen=True)
class TaskBrief:
    brief_id: str
    title: str
    goal: str
    acceptance_criteria: tuple[str, ...]
    non_goals: tuple[str, ...]
    context_sources: tuple[str, ...]
    documentation_references: tuple[str, ...]
    asset_references: tuple[str, ...]
    open_questions: tuple[str, ...]
    submitter_identity: str
    created_at: str
    repository_id: str
    requested_write_scope: tuple[str, ...]
    requested_checks: tuple[str, ...]
    schema_version: str = TASK_BRIEF_VERSION

    @classmethod
    def from_object(cls, value: Any) -> "TaskBrief":
        if not isinstance(value, dict):
            raise ConfigurationError("TaskBrief must be a JSON object")
        required = {
            "schema_version", "brief_id", "title", "goal", *_LIST_FIELDS,
            "submitter_identity", "created_at", "repository_id",
        }
        missing = sorted(required - value.keys())
        extra = sorted(value.keys() - required)
        if missing:
            raise ConfigurationError(f"TaskBrief missing fields: {', '.join(missing)}")
        if extra:
            raise ConfigurationError(f"TaskBrief has unknown fields: {', '.join(extra)}")
        if value["schema_version"] != TASK_BRIEF_VERSION:
            raise ConfigurationError("unsupported TaskBrief schema_version")
        brief_id = value["brief_id"]
        if not isinstance(brief_id, str) or not _ID_PATTERN.fullmatch(brief_id):
            raise ConfigurationError("TaskBrief.brief_id has an invalid format")
        strings: dict[str, str] = {}
        for field in ("title", "goal", "submitter_identity", "created_at", "repository_id"):
            item = value[field]
            if not isinstance(item, str) or not item.strip():
                raise ConfigurationError(f"TaskBrief.{field} must be a non-empty string")
            strings[field] = item.strip()
        if len(strings["title"]) > 300:
            raise ConfigurationError("TaskBrief.title exceeds 300 characters")
        try:
            created = datetime.fromisoformat(strings["created_at"].replace("Z", "+00:00"))
        except ValueError as exc:
            raise ConfigurationError("TaskBrief.created_at must be ISO-8601") from exc
        if created.tzinfo is None:
            raise ConfigurationError("TaskBrief.created_at must include a timezone")
        lists = {field: _string_list(value[field], field) for field in _LIST_FIELDS}
        if not lists["acceptance_criteria"]:
            raise ConfigurationError("TaskBrief.acceptance_criteria must not be empty")
        if not lists["requested_write_scope"]:
            raise ConfigurationError("TaskBrief.requested_write_scope must not be empty")
        return cls(
            brief_id=brief_id,
            title=strings["title"],
            goal=strings["goal"],
            submitter_identity=strings["submitter_identity"],
            created_at=strings["created_at"],
            repository_id=strings["repository_id"],
            **lists,
        )

    @classmethod
    def from_path(cls, path: str | Path) -> "TaskBrief":
        source = Path(path).expanduser().resolve()
        try:
            body = json.loads(source.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ConfigurationError(f"cannot load TaskBrief {source}: {exc}") from exc
        return cls.from_object(body)

    @classmethod
    def legacy(
        cls,
        *,
        task_id: str,
        repository_id: str,
        objective: str,
        write_scope: Iterable[str],
        checks: Iterable[str],
        created_at: str,
        submitter_identity: str = "human",
    ) -> "TaskBrief":
        safe_task = re.sub(r"[^A-Za-z0-9._-]+", "-", task_id).strip("._-") or "task"
        brief_id = f"brief-{safe_task}"
        if len(brief_id) > 128:
            identity = hashlib.sha256(task_id.encode("utf-8")).hexdigest()[:16]
            brief_id = f"brief-{safe_task[:104]}-{identity}"
        return cls.from_object({
            "schema_version": TASK_BRIEF_VERSION,
            "brief_id": brief_id,
            "title": objective.strip()[:300],
            "goal": objective,
            "acceptance_criteria": ["required checks pass", "candidate remains within requested write scope"],
            "non_goals": [],
            "context_sources": [],
            "documentation_references": [],
            "asset_references": [],
            "open_questions": [],
            "submitter_identity": submitter_identity,
            "created_at": created_at,
            "repository_id": repository_id,
            "requested_write_scope": list(write_scope),
            "requested_checks": list(checks),
        })

    def to_object(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "brief_id": self.brief_id,
            "title": self.title,
            "goal": self.goal,
            "acceptance_criteria": list(self.acceptance_criteria),
            "non_goals": list(self.non_goals),
            "context_sources": list(self.context_sources),
            "documentation_references": list(self.documentation_references),
            "asset_references": list(self.asset_references),
            "open_questions": list(self.open_questions),
            "submitter_identity": self.submitter_identity,
            "created_at": self.created_at,
            "repository_id": self.repository_id,
            "requested_write_scope": list(self.requested_write_scope),
            "requested_checks": list(self.requested_checks),
        }

    def canonical_bytes(self) -> bytes:
        return json.dumps(
            self.to_object(), sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()
