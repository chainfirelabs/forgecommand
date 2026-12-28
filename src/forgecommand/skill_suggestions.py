"""Suggestions for skills: what repeats, and the right kind of result for it (FC-25, D-075, ECO-D-006).

A read-only, deterministic advisor.  No model is used, nothing is started and nothing is written.  For a window of time (30 days by default, 90 at most) it looks at the controller's own durable records
and finds work that repeats:

* **A repeated check** (kind ``procedure``): the same normalised check command appears in at least ``N`` tasks (``tasks.required_checks_json`` and the checks recorded in ``attempts.verification_json``),
  from at least ``N`` distinct requests where the request is known (a task with no known request counts as its own).  A procedure belongs in the project's repository, as a script or a check, not in the
  skill store: a skill is guidance, and an agent-created skill may carry no program.
* **A repeated objective** (kind ``guidance``): the same normalised objective (``rework_text.normalise``, then a digest) appears in at least ``N`` tasks.  An instruction package could hold it, so the
  registry is searched first: each registered skill's name and the description in its ``SKILL.md`` front matter are compared with the objective's words by a deterministic word-overlap score (the Jaccard
  index of the two sets of words, at least ``MATCH_THRESHOLD``).  A match turns the advice into "assign that skill instead".

**Request texts are never read.**  They live in private files, are swept after 90 days and are gated by D-033; only the database records above are used.

**Privacy (D-033).**  ``load`` reads every record in ONE read transaction, each table with its own limit (a table that reaches it sets ``truncated``).  ``build`` is pure and decides who sees what from a
``visibility.Reading``: a suggestion is shown only to a reader who may read **every** project it involves, otherwise it is left out entirely (so its existence is not revealed); task ids appear only for
tasks the reader may read; **objective text is never shown**; the normalised key (the check command, or for guidance the digest of the normalised objective) is shown only to an administrator, and every
reader gets a short digest of it.  A key that looks like a secret is not shown to anyone.

Each suggestion has a stable id: the first 16 hex characters of the sha256 of its kind and normalised key, so it does not depend on the order the records were read in.  No model, provider or product name
appears here.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any, Iterable, Mapping, Sequence

from . import rework_text, visibility
from . import skill_store as store_module
from .errors import ConductorError

SCHEMA_VERSION = "1.0"
DEFAULT_SINCE_DAYS = 30
MAX_SINCE_DAYS = 90
DEFAULT_MIN = 3
MIN_RANGE = (2, 20)
PROCEDURE = "procedure"
GUIDANCE = "guidance"
KINDS = (PROCEDURE, GUIDANCE)
ID_CHARS = 16
SHORT_DIGEST = 12
MAX_SUGGESTIONS = 100
MAX_TASK_IDS = 10
MAX_PROJECTS_SHOWN = 20
MAX_KEY_CHARS = 500                   # (a check command longer than this is not a candidate for a shared script)
MAX_SKILLS_SCANNED = 200
MAX_DESCRIPTION_CHARS = 600
CHUNK = 400
LIMITS = {"tasks": 5000, "attempts": 10000, "links": 5000}
# The score is the Jaccard index of two sets of words: |shared| / |all words of either|.  An objective is long and a description short, so a high score is rare and means the skill really is about the same
# thing; 0.25 keeps a match to a skill whose description and the objective share about a quarter of their vocabulary.  Changing this constant changes what is suggested, so it is documented and tested.
MATCH_THRESHOLD = 0.25
MIN_WORD_CHARS = 3
STOP_WORDS = frozenset("the and for with that this from are was were has have had not but you your into onto over under about when then than them they their there these those will would should could can may must "
                       "out all any each per use using used make made new add run runs running".split())
_WORD = re.compile(r"[^\W_]+")
_WINDOW = re.compile(r"^(\d{1,3})d?$")
SUGGEST_COMMAND = "forgecommand skill suggest"
DRAFT_COMMAND = "forgecommand skill draft"


class SuggestionsInvalid(ConductorError):
    """A request for suggestions that is not allowed; the message says what to use instead."""


# ====================================================================================================== the request
def parse_window(since: str | None, minimum: int | None) -> tuple[int, int]:
    """``(days, N)`` from ``--since`` (``30d``, ``7d``, or a plain number of days; 1 to 90) and ``--min`` (2 to 20), or ``SuggestionsInvalid`` in plain words."""
    days = DEFAULT_SINCE_DAYS
    if since is not None:
        found = _WINDOW.fullmatch(str(since).strip().lower())
        days = int(found.group(1)) if found else 0
        if not 1 <= days <= MAX_SINCE_DAYS:
            raise SuggestionsInvalid(f"The window is a number of days from 1 to {MAX_SINCE_DAYS}, for example 30d. Use: {SUGGEST_COMMAND} --since 30d")
    count = DEFAULT_MIN if minimum is None else minimum
    if isinstance(count, bool) or not isinstance(count, int) or not MIN_RANGE[0] <= count <= MIN_RANGE[1]:
        raise SuggestionsInvalid(f"The smallest number of repeats is a whole number from {MIN_RANGE[0]} to {MIN_RANGE[1]}, for example 3. Use: {SUGGEST_COMMAND} --min 3")
    return days, count


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


# ====================================================================================================== the records (one read transaction, each table bounded)
def load(db: Any, *, days: int, now: datetime) -> dict[str, Any]:
    """The tasks created in the window, their recorded checks and the requests they came from, read in ONE read transaction.  Never a request file; never anything but database records."""
    limited: list[str] = []

    def chunks(items: Sequence[str]) -> Iterable[Sequence[str]]:
        for index in range(0, len(items), CHUNK):
            yield items[index:index + CHUNK]

    def bounded(table: str, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if len(rows) > LIMITS[table]:
            limited.append(table)
            return rows[:LIMITS[table]]
        return rows

    since = _iso(now - timedelta(days=days))
    with db.transaction(immediate=False) as connection:
        tasks = bounded("tasks", [dict(row) for row in connection.execute(
            "SELECT task_id,repository_id,objective,required_checks_json,created_at FROM tasks WHERE created_at>=? ORDER BY created_at DESC,task_id LIMIT ?", (since, LIMITS["tasks"] + 1))])
        ids = [str(row["task_id"]) for row in tasks]
        attempts: list[dict[str, Any]] = []
        links: list[dict[str, Any]] = []
        for part in chunks(ids):
            marks = ",".join("?" for _ in part)
            if len(attempts) <= LIMITS["attempts"]:
                attempts.extend(dict(row) for row in connection.execute(f"SELECT task_id,verification_json FROM attempts WHERE verification_json IS NOT NULL AND task_id IN ({marks})", tuple(part)))
            if len(links) <= LIMITS["links"]:
                links.extend(dict(row) for row in connection.execute(
                    f"SELECT pn.task_id AS task_id,l.request_id AS request_id FROM plan_nodes pn JOIN request_plan_links l ON l.objective_plan_id=pn.plan_id WHERE pn.task_id IN ({marks})", tuple(part)))
        attempts, links = bounded("attempts", attempts), bounded("links", links)
    return {"tasks": tasks, "attempts": attempts, "links": links, "truncated_tables": sorted(set(limited))}


# ====================================================================================================== words
def words_of(text: str) -> frozenset[str]:
    """The words of a text, normalised (``rework_text.normalise``): letters and digits, at least three characters, without the common words that carry no meaning here."""
    return frozenset(word for word in _WORD.findall(rework_text.normalise(text)) if len(word) >= MIN_WORD_CHARS and word not in STOP_WORDS)


def overlap(left: frozenset[str], right: frozenset[str]) -> float:
    """The Jaccard index of two sets of words (0 for two empty sets)."""
    union = left | right
    return len(left & right) / len(union) if union else 0.0


def registry_texts(skills: Iterable[Mapping[str, Any]], store: Any) -> list[dict[str, str]]:
    """``[{id, name, description, status}]`` of the registered skills: the description is the one in the package's ``SKILL.md`` front matter (read through the digest-verified store; ``""`` when the package or
    its front matter cannot be read).  At most ``MAX_SKILLS_SCANNED`` skills."""
    from . import skill_lint
    out: list[dict[str, str]] = []
    for entry in list(skills)[:MAX_SKILLS_SCANNED]:
        description = ""
        try:
            files = store.read_package(str(entry.get("digest")))
            values, _warnings = skill_lint.parse_front_matter(files[store_module.REQUIRED_FILE].decode("utf-8", "replace"))
            description = values.get("description", "")[:MAX_DESCRIPTION_CHARS]
        except (store_module.SkillStoreRefused, skill_lint.FrontMatterError, KeyError, OSError, ValueError):
            description = ""
        out.append({"id": str(entry.get("id")), "name": str(entry.get("name") or ""), "description": description, "status": str(entry.get("status") or ""), "scope": str(entry.get("scope") or "")})
    return out


def best_match(objective_words: frozenset[str], texts: Sequence[Mapping[str, str]]) -> tuple[Mapping[str, str], float] | None:
    """The registered skill whose name and description overlap the objective's words most, if the overlap is at least ``MATCH_THRESHOLD`` (ties go to the smaller id), else ``None``."""
    best: tuple[Mapping[str, str], float] | None = None
    for item in sorted(texts, key=lambda row: row["id"]):
        score = overlap(objective_words, words_of(f"{item['name']} {item['description']}"))
        if score >= MATCH_THRESHOLD and (best is None or score > best[1]):
            best = (item, score)
    return best


# ====================================================================================================== the answer
def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def suggestion_id(kind: str, key: str) -> str:
    """The stable id of a suggestion: the first 16 hex characters of the sha256 of its kind and normalised key."""
    return _digest(f"{kind}\n{key}")[:ID_CHARS]


def _commands(value: Any) -> list[str]:
    try:
        items = json.loads(str(value)) if value else []
    except (TypeError, ValueError):
        return []
    return [item for item in items if isinstance(item, str)] if isinstance(items, list) else []


def _verified_commands(value: Any) -> list[str]:
    try:
        body = json.loads(str(value)) if value else {}
    except (TypeError, ValueError):
        return []
    checks = body.get("checks") if isinstance(body, dict) else None
    return [str(item["command"]) for item in checks or [] if isinstance(item, dict) and isinstance(item.get("command"), str)]


def _visible(reading: visibility.Reading, project: str) -> bool:
    return bool(reading.sees_all or reading.project_ok(project))


def _task_visible(reading: visibility.Reading, task_id: str, project: str) -> bool:
    return bool(reading.sees_all or reading.task_ok(task_id, project))


def _skill_visible(reading: visibility.Reading, skill: Mapping[str, str]) -> bool:
    """Whether the reader may be told this skill exists: any skill for an administrator's view; otherwise a deployment-wide skill, or a project-limited one of a project the reader may read.  A skill with no
    readable scope is shown to nobody else (fail closed)."""
    scope = str(skill.get("scope") or "")
    if reading.admin_view:
        return True
    return scope == "deployment" or (scope.startswith("project:") and _visible(reading, scope[len("project:"):]))


def build(records: Mapping[str, Any], reading: visibility.Reading, skills: Sequence[Mapping[str, str]], *, days: int, minimum: int, project: str | None = None, now: datetime,
          unlimited: bool = False) -> dict[str, Any]:
    """The suggestions for these records, for this reader.  Pure: no database, no clock, no settings.  ``skills`` is ``registry_texts``; ``project`` limits the answer to suggestions that involve it (after the
    privacy rule, so a mixed suggestion a reader may not fully see stays hidden)."""
    skills = [item for item in skills if _skill_visible(reading, item)]          # (the advice never names a skill the reader may not see)
    task_rows = {str(row["task_id"]): row for row in records.get("tasks", [])}
    requests: dict[str, str] = {}
    for row in records.get("links", []):
        requests.setdefault(str(row["task_id"]), str(row["request_id"]))
    checks: dict[str, set[str]] = {}
    for row in task_rows.values():
        checks.setdefault(str(row["task_id"]), set()).update(_commands(row.get("required_checks_json")))
    for row in records.get("attempts", []):
        if str(row["task_id"]) in checks:
            checks[str(row["task_id"])].update(_verified_commands(row.get("verification_json")))
    by_check: dict[str, set[str]] = {}
    for task_id, commands in checks.items():
        for command in commands:
            key = rework_text.normalise(command)
            if key and len(key) <= MAX_KEY_CHARS:
                by_check.setdefault(key, set()).add(task_id)
    by_objective: dict[str, set[str]] = {}
    words: dict[str, frozenset[str]] = {}
    for task_id, row in task_rows.items():
        normalised = rework_text.normalise(str(row.get("objective") or ""))
        if normalised:
            key = _digest(normalised)
            by_objective.setdefault(key, set()).add(task_id)
            words.setdefault(key, words_of(normalised))
    found: list[dict[str, Any]] = []
    for kind, groups in ((PROCEDURE, by_check), (GUIDANCE, by_objective)):
        for key, task_ids in groups.items():
            origins = {requests.get(task_id) or f"task:{task_id}" for task_id in task_ids}
            if len(task_ids) < minimum or (kind == PROCEDURE and len(origins) < minimum):
                continue
            projects = sorted({str(task_rows[task_id]["repository_id"]) for task_id in task_ids})
            if not all(_visible(reading, name) for name in projects):
                continue          # (a suggestion that involves a project the reader may not read is left out entirely)
            if project is not None and project not in projects:
                continue
            found.append(_one(kind, key, task_ids, task_rows, requests, projects, reading, skills, words.get(key, frozenset())))
    found.sort(key=lambda item: (-item["tasks"], item["kind"], item["id"]))
    shown = found if unlimited else found[:MAX_SUGGESTIONS]
    truncated = bool(records.get("truncated_tables")) or len(shown) < len(found)
    return {"schema_version": SCHEMA_VERSION, "since_days": days, "min": minimum, "window_from": _iso(now - timedelta(days=days)), "suggestions": shown,
            "truncated": truncated, **({"truncated_tables": list(records["truncated_tables"])} if records.get("truncated_tables") else {}),
            "note": "Suggestions come from the controller's own records of tasks and checks (never from request texts) and no model is used. A suggestion shows no objective text. "
                    "Nothing is created, enabled or assigned by looking at it."}


def _one(kind: str, key: str, task_ids: set[str], task_rows: Mapping[str, Mapping[str, Any]], requests: Mapping[str, str], projects: list[str], reading: visibility.Reading,
         skills: Sequence[Mapping[str, str]], objective_words: frozenset[str]) -> dict[str, Any]:
    full = _digest(key) if kind == PROCEDURE else key
    readable = sorted(task_id for task_id in task_ids if _task_visible(reading, task_id, str(task_rows[task_id]["repository_id"])))
    known = {requests[task_id] for task_id in task_ids if task_id in requests}
    shown_key: str | None = None
    if reading.admin_view and not store_module.looks_secret(key):
        shown_key = key
    item: dict[str, Any] = {"id": suggestion_id(kind, key), "kind": kind, "tasks": len(task_ids), "requests": len(known), "projects": projects[:MAX_PROJECTS_SHOWN],
                            "task_ids": readable[:MAX_TASK_IDS], "key_digest": full[:SHORT_DIGEST], **({"key": shown_key} if shown_key is not None else {})}
    first = projects[0]
    if kind == PROCEDURE:
        item["recommendation"] = (f"The same check ran in {len(task_ids)} tasks in {', '.join(projects[:5])}. This is a procedure: put it in the project's repository as a script or a check, "
                                  "not in the skill store (a skill holds guidance, and an agent-created skill may carry no programs). Ask for it as a separate request.")
        return item
    match = best_match(objective_words, skills)
    if match is not None:
        skill, score = match
        enable = "" if skill["status"] == "enabled" else f" It is {skill['status']}, so enable it first: forgecommand skill enable {skill['id']}."
        item["existing_skill"] = {"id": skill["id"], "name": skill["name"], "status": skill["status"], "overlap": round(score, 2)}
        item["recommendation"] = (f"The skill `{skill['id']}` may already cover this; assign it instead: forgecommand skill assign {skill['id']} --to project:{first}.{enable}")
    else:
        item["recommendation"] = (f"The same objective was given in {len(task_ids)} tasks in {', '.join(projects[:5])}. An instruction package could hold this guidance. "
                                  f"To ask an agent to draft one: {DRAFT_COMMAND} --id your-skill-id --project {first} --from {item['id']}")
    return item


def for_reader(db: Any, reading: visibility.Reading, skills: Sequence[Mapping[str, str]], *, since: str | None = None, minimum: int | None = None, project: str | None = None,
               now: datetime | None = None, unlimited: bool = False) -> dict[str, Any]:
    """The whole read: parse the window, load the records, build the answer."""
    days, count = parse_window(since, minimum)
    moment = now or datetime.now(UTC)
    return build(load(db, days=days, now=moment), reading, skills, days=days, minimum=count, project=project, now=moment, unlimited=unlimited)


def find(db: Any, reading: visibility.Reading, skills: Sequence[Mapping[str, str]], suggestion: str, *, now: datetime | None = None) -> dict[str, Any] | None:
    """The suggestion with this id as this reader may see it, or ``None``.  The widest window and the smallest repeat count are searched, so any id ``skill suggest`` could have shown is found (the id depends
    only on the kind and the key)."""
    answer = for_reader(db, reading, skills, since=f"{MAX_SINCE_DAYS}d", minimum=MIN_RANGE[0], now=now, unlimited=True)          # (found by id among all of them, not among the first 100 shown)
    return next((item for item in answer["suggestions"] if item["id"] == suggestion), None)
