"""Adopting a derived skill variant: what a person is asked to decide, and every check behind it (FC-24, D-073, ECO-D-006).

An agent writes the files of a variant under ``skill-variants/<skill>/<kind>/`` as ordinary work (a request, a confirmed plan, sandboxed work, the controller's verification, a person's approval of the task).
Nothing exists as a variant until a person **adopts** it.  ``inspect`` is the one place that judges whether an approved task can be adopted, and it is used three times with the same answer: to bind the
precondition digest (``facts``), to show the person what they are deciding (``preview``) and again, under the execution lock, immediately before anything is stored (``execute``).

Everything is read from the controller's own records and from **Git objects**, never from a working tree:

* **The task was approved by a person.**  An approval of this task (``TASK_APPROVED``, written by ``task.approve`` or by ``changeset.approve`` for a step of a set) is recorded since the task last reached its
  decision, and the intent that made it was sent by a human principal (the intent ledger names the principal's kind), not by automation.  The approval is for the candidate the controller verified: the approved
  commit is the commit the newest attempt's verification names, and that attempt finished before the approval was recorded.
* **The task could write only the variant folder.**  Every write scope the task was given lies inside ``skill-variants/<skill>/<kind>/`` (no ``.`` or ``..`` segment), and the controller enforces it at
  verification, so the task could not have changed anything else.  Any task approved by a person that meets this qualifies, whoever made it (``skill adapt``, ``run --scope``, ``task add --scope`` or a plan
  template): the guard is the person's approval of the task, the separate adoption by a person with its preview, and the Markdown-only rule.  There is no stored link to ``skill adapt``.
* **The task was given the source skill as a reference**, at the digest the skill has now: the newest attempt's frozen packet lists it.  A skill whose package changed since is refused, so a variant is never adopted
  for content the agent did not see.  The packet's adapter record for the skill (id, version, kind) must still be the adapter registered for that kind: after an adapter change the task is refused ("adapt it again").
* **The files are read from the approved candidate commit**, under the variant folder only, with every entry a plain file; they pass the skill store's package rules and the **variant rule** against the source package
  (only Markdown differs, every other file is byte-identical at the same path, no non-Markdown file is added, ``SKILL.md`` is present).
* **The adapter is the one the variant will be linked to**: the format adapter now registered for the kind (id and version).

Every refusal is plain words that say what failed, why it matters and what to do, and nothing is stored.  Reading only: this module writes nothing.  No model, provider or product name appears here.
"""
from __future__ import annotations

import difflib
import json
import sqlite3
import subprocess
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping

from . import skill_adapters as adapters_module
from . import skill_lint
from . import skill_store as store_module
from . import skill_variants as variants_module
from .errors import ConductorError
from .job_files import JobFiles, safe_commit

MAX_FILES = store_module.MAX_FILES
HUMAN_INTENTS = ("task.approve", "changeset.approve")
MAX_CHANGES_SHOWN = 64


class VariantRefused(ConductorError):
    """A variant that cannot be adopted; the message says what failed, why it matters and what to do.  Nothing was stored."""


@dataclass(frozen=True)
class Adoptable:
    """What an approved task offers: everything the person decides on, and everything the controller stores."""

    skill_id: str
    kind: str
    task_id: str
    request_id: str
    candidate_sha: str
    repository_id: str
    approver: str
    approved_at: str
    approval_id: int
    source_digest: str
    adapter_id: str
    adapter_version: int
    variant_digest: str
    files: Mapping[str, bytes] = field(repr=False)
    changes: tuple[dict[str, Any], ...] = ()

    @property
    def package_digest(self) -> str:
        """The digest of the package this adoption would store (the variant's)."""
        return self.variant_digest

    def facts(self) -> dict[str, Any]:
        """What binds a precondition digest: the task, the approval, the candidate and the digests of both packages and the adapter (never file contents)."""
        return {"task": self.task_id, "request": self.request_id, "candidate": self.candidate_sha, "approver": self.approver, "approved_at": self.approved_at, "approval": self.approval_id, "source": self.source_digest,
                "variant": self.variant_digest, "adapter": [self.adapter_id, self.adapter_version]}


def _refuse(what: str, why: str, todo: str) -> VariantRefused:
    return VariantRefused(f"{what} {why} {todo} Nothing was stored.")


def _moment(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def facts_unavailable(skill_id: str, kind: str, task_id: str, why: str) -> dict[str, Any]:
    """The facts of a request whose task cannot be read (so a plan made now is stale as soon as the task can be)."""
    return {"task": task_id, "unavailable": why[:200], "skill": skill_id, "kind": kind}


# ====================================================================================================== the task and its approval
def _task(db: Any, task_id: str) -> Mapping[str, Any]:
    rows = db.query("SELECT task_id,repository_id,state,allowed_write_scope_json FROM tasks WHERE task_id=?", (task_id,))
    if not rows:
        raise _refuse(f"There is no task {store_module._echo(task_id, 60)}.", "The id may be mistyped or the task may have been removed.",
                      "See your tasks with: forgecommand task list.")
    return rows[0]


def _scopes(row: Mapping[str, Any]) -> Any:
    try:
        return json.loads(str(row["allowed_write_scope_json"]))
    except (TypeError, ValueError):
        return None


def _attempt(db: Any, task_id: str, noun: str = "variant") -> Mapping[str, Any]:
    rows = db.query("SELECT attempt_id,attempt_number,result_commit_sha,verification_json,task_packet_json,completed_at FROM attempts WHERE task_id=? ORDER BY attempt_number DESC LIMIT 1", (task_id,))
    if not rows:
        raise _refuse(f"The task {task_id} has not been worked on yet, so there is no result to adopt.", f"A {noun} is read from the candidate commit the controller verified and a person approved.",
                      "Wait for the step to finish and be approved, then try again.")
    return rows[0]


def _approval(db: Any, task_id: str, noun: str = "variant") -> tuple[str, str, str, int]:
    """``(approver, approved_at, approved commit, the approval record's id)`` of the approval a person recorded for this task, or a refusal in plain words."""
    from . import dependency_state, operator_state
    with closing(db.connect()) as connection:
        change = operator_state.approved_change(connection, task_id)
        if change is None:
            raise _refuse(f"The task {task_id} has not been approved.", f"A {noun} is adopted only from work a person approved.",
                          f"Look at the task's result and approve it first (forgecommand task approve {task_id}, or changeset approve for a step of a set).")
        record = operator_state.approval_record(connection, task_id)
        member = operator_state._set_of(connection, task_id)
        targets = [task_id, *([member] if member else [])]
        marks = ",".join("?" for _ in targets)
        commit = dependency_state.candidate_commit(connection, task_id)
        kinds = connection.execute(f"SELECT DISTINCT principal_kind FROM controller_intents WHERE principal_id=? AND outcome='SUCCEEDED' AND intent_type IN ({','.join('?' for _ in HUMAN_INTENTS)}) "
                                   f"AND target IN ({marks})", (str(record[2]), *HUMAN_INTENTS, *targets)).fetchall()
    if [str(row[0]) for row in kinds] != ["human"]:
        raise _refuse(f"The approval of the task {task_id} was not recorded as a person's decision (it was made by {store_module._echo(str(record[2]), 60)}).",
                      f"Automation never approves the work a {noun} is adopted from.", "A person must approve the task (forgecommand task approve), then try again.")
    if not safe_commit(commit):
        raise _refuse(f"The approved result of the task {task_id} has no commit the controller can read.", f"A {noun} is read from the approved candidate commit.", "Look at the task with: forgecommand task show.")
    return str(record[2]), str(record[1]), str(commit), int(record[0])


def _verified_candidate(attempt: Mapping[str, Any], approved: str, approved_at: str, task_id: str) -> None:
    try:
        verification = json.loads(str(attempt["verification_json"])) if attempt["verification_json"] else {}
    except (TypeError, ValueError):
        verification = {}
    if not isinstance(verification, dict) or verification.get("status") != "VERIFIED" or verification.get("candidate_sha") != approved:
        raise _refuse(f"The approved result of the task {task_id} is not the candidate the controller verified.", "A person's approval covers exactly the work the controller checked, and a different commit was not approved.",
                      "Look at the task with: forgecommand task show, and approve its current result.")
    finished, approved_when = _moment(attempt["completed_at"]), _moment(approved_at)
    if finished is None or approved_when is None or finished > approved_when:
        raise _refuse(f"The task {task_id} finished its latest attempt after the approval was recorded.", "The approval was for earlier work, not for this candidate.", "Approve the task again, then try again.")


def _given(attempt: Mapping[str, Any], skill_id: str, digest: str, kind: str, project: str) -> None:
    try:
        packet = json.loads(str(attempt["task_packet_json"]))
        skills = (packet.get("capabilities") or {}).get("skills") if isinstance(packet, dict) and isinstance(packet.get("capabilities"), dict) else None
    except (TypeError, ValueError):
        skills = None
    mine = next((item for item in skills or [] if isinstance(item, dict) and item.get("id") == skill_id), None)
    if mine is None:
        raise _refuse(f"The task was not given the skill {skill_id} as a reference, so it was not made from it.",
                      "A variant is adopted only from work that saw the skill it adapts.", f"Allow the skill for the project (forgecommand skill assign {skill_id} --to project:{project}), then ask again with: {variants_module.ADAPT_COMMAND} {skill_id} --kind {kind} --project {project}.")
    if mine.get("digest") != digest:
        raise _refuse(f"The skill {skill_id} changed since the task was given it (it was given package {str(mine.get('digest'))[:12]}, and the skill's package is now {digest[:12]}).",
                      "A variant made from older content would not match the skill as it is now.", f"Ask for a new variant: {variants_module.ADAPT_COMMAND} {skill_id} --kind {kind} --project {project}.")
    recorded = mine.get("adapter")
    if (not isinstance(recorded, dict) or not isinstance(recorded.get("id"), str) or not isinstance(recorded.get("kind"), str) or not isinstance(recorded.get("version"), int)
            or isinstance(recorded.get("version"), bool)):
        raise _refuse(f"The task's record of the format adapter that prepared the skill {skill_id} for it cannot be read.", "The adapter is part of what the agent was given, so a variant cannot be tied to it.",
                      f"Ask for a new variant: {variants_module.ADAPT_COMMAND} {skill_id} --kind {kind} --project {project}.")
    try:
        now = adapters_module.for_kind(recorded["kind"])
    except adapters_module.NoAdapter:
        now = None
    if now is None or (now.id, now.version) != (recorded["id"], recorded["version"]):
        raise _refuse(f"The format adapter changed since the task (it was given the skill as prepared by {recorded['id']}@{recorded['version']} for {recorded['kind']}, and the adapter now is "
                      f"{'none' if now is None else now.name}).", "The variant would be linked to an adapter the agent did not see its source through.",
                      f"Adapt it again: {variants_module.ADAPT_COMMAND} {skill_id} --kind {kind} --project {project}.")


# ====================================================================================================== the files
def _read_folder(db: Any, repository_id: str, commit: str, folder: str, task_id: str, noun: str = "variant") -> dict[str, bytes]:
    rows = db.query("SELECT local_checkout FROM repositories WHERE repository_id=?", (repository_id,))
    if not rows or not rows[0]["local_checkout"]:
        raise _refuse(f"The repository {store_module._echo(repository_id, 60)} has no registered checkout, so the candidate commit cannot be read.", f"A {noun} is read from Git, never from a working copy.",
                      "See the repositories with: forgecommand repo list.")
    from .gitops import GitCoordinator
    reader = JobFiles(GitCoordinator())
    try:
        entries = reader.tree(Path(str(rows[0]["local_checkout"])), commit, folder, MAX_FILES)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise _refuse(f"The candidate commit {commit[:12]} of the task {task_id} could not be read from Git.", f"A {noun} is adopted only from the commit a person approved.",
                      "Check that the repository's checkout still holds the task's result (forgecommand task show), then try again.") from None
    if not entries:
        raise _refuse(f"The approved commit {commit[:12]} holds no files under {folder}/.", f"The {noun} is read from that folder only.",
                      f"Check that the task wrote its {noun} there (forgecommand task show {task_id}).")
    if len(entries) > MAX_FILES:
        raise _refuse(f"The folder {folder}/ holds more than {MAX_FILES} files.", "A skill package holds at most that many.", f"Ask for a smaller {noun}.")
    files: dict[str, bytes] = {}
    for path, entry in sorted(entries.items()):
        if entry.kind != "file" or not entry.fetchable or entry.size is None:
            raise _refuse(f"The entry {store_module._echo(path, 60)} under {folder}/ is not a plain file (a link, a submodule or a file too large to check).", "A skill package holds plain text files only.",
                          f"Ask for the {noun} again without it.")
        try:
            files[path] = reader.read_blob(Path(str(rows[0]["local_checkout"])), entry)
        except (OSError, subprocess.SubprocessError):
            raise _refuse(f"The file {store_module._echo(path, 60)} could not be read from the candidate commit.", f"A {noun} is adopted only from the commit a person approved.", "Try again.") from None
    return files


def _line_counts(before: bytes | None, after: bytes | None) -> tuple[int, int]:
    old = [] if before is None else before.decode("utf-8", "replace").splitlines()
    new = [] if after is None else after.decode("utf-8", "replace").splitlines()
    added = removed = 0
    for line in difflib.unified_diff(old, new, lineterm="", n=0):
        if line.startswith("+") and not line.startswith("+++"):
            added += 1
        elif line.startswith("-") and not line.startswith("---"):
            removed += 1
    return added, removed


def changes_between(source: Mapping[str, bytes], variant: Mapping[str, bytes]) -> list[dict[str, Any]]:
    """The Markdown files a variant changes against its source (after ``placeable``): path, whether it was changed, added or left out, and the lines added and removed.  Never contents."""
    kept, offered = adapters_module.placeable(source), adapters_module.placeable(variant)
    rows = []
    for path in sorted(set(kept) | set(offered)):
        if not path.endswith(adapters_module.TEXT_SUFFIX) or kept.get(path) == offered.get(path):
            continue
        added, removed = _line_counts(kept.get(path), offered.get(path))
        rows.append({"path": path, "change": "added" if path not in kept else ("left out" if path not in offered else "changed"), "lines_added": added, "lines_removed": removed})
    return rows


# ====================================================================================================== the one judgement
def inspect(db: Any, record: Any, store: store_module.SkillStore, skill_id: str, kind: str, task_id: str) -> Adoptable:
    """Everything that must hold for a person to adopt the variant an approved task wrote, or ``VariantRefused`` in plain words.  Reads the controller's records, Git objects and the skill store; writes nothing."""
    skill = store_module.by_id(record.skills).get(skill_id)
    if skill is None:
        raise _refuse(f"There is no skill called {store_module._echo(skill_id, 60)}.", "The list may be out of date.", "See the skills with: forgecommand skill list.")
    if not isinstance(kind, str) or not store_module.ADAPTER_KIND.fullmatch(kind):
        raise _refuse(f"{store_module._echo(kind, 60)} is not a kind of agent tool.", "A kind is lowercase letters, digits, dots, hyphens and underscores.", "See the kinds with: forgecommand skill inspect.")
    declared = skill_lint.declared_kinds(skill)
    if not skill_lint.declares_kind(skill, kind):
        raise _refuse(f"The skill {skill_id} is declared for other agent tools ({', '.join(sorted(declared))[:120]}), not {kind}.", "A step for that kind is never given the skill, so a variant for it would never be placed.",
                      f"Change what the skill declares first (forgecommand skill edit {skill_id} --adapter-kind {kind}).")
    try:
        adapter = adapters_module.for_kind(kind)
    except adapters_module.NoAdapter:
        raise _refuse(f"No format adapter is registered for the agent tool kind {kind}.", "A variant is linked to the adapter that prepares skills for its kind.", "Use a kind the controller has an adapter for.") from None
    digest = str(skill["digest"])
    existing = variants_module.for_key(record.variants, skill=skill_id, source_digest=digest, adapter_kind=kind, adapter_id=adapter.id, adapter_version=adapter.version)
    if existing is not None:
        raise _refuse(f"The skill {skill_id} already has a variant for {kind} (variant {existing['id']}), made from this package with the format adapter {adapter.name}.",
                      "A variant is never edited in place.", f"Revoke it first ({variants_module.REVOKE_COMMAND} {skill_id} {existing['id']}), then adopt another.")
    task = _task(db, task_id)
    if not variants_module.scope_is_confined(_scopes(task), skill_id, kind):
        raise _refuse(f"The task {task_id} was not limited to the folder {variants_module.folder(skill_id, kind)}/ (every write scope must lie inside it).",
                      "A variant is adopted only from work that could change nothing else.", f"Ask for the variant with: {variants_module.ADAPT_COMMAND} {skill_id} --kind {kind} --project {task['repository_id']}.")
    attempt = _attempt(db, task_id)
    approver, approved_at, commit, approval_id = _approval(db, task_id)
    _verified_candidate(attempt, commit, approved_at, task_id)
    _given(attempt, skill_id, digest, kind, str(task["repository_id"]))
    try:
        source = store.read_package(digest)
    except store_module.SkillStoreRefused as exc:
        raise _refuse(f"The stored package of the skill {skill_id} is missing or damaged ({str(exc)[:200]}).", "The variant cannot be compared with its source.", "Restore the package, then try again.") from None
    files = _read_folder(db, str(task["repository_id"]), commit, variants_module.folder(skill_id, kind), task_id)
    try:
        checked = store_module.checked_files(files)
    except store_module.SkillStoreRefused as exc:
        raise _refuse("The variant's files are not a skill package:", str(exc).replace(" Nothing was stored.", ""), "Ask for the variant again.") from None
    problems = adapters_module.variant_problems(source, checked)
    if problems:
        raise _refuse(f"The variant breaks the variant rule: {'; '.join(problems)}.", "Only Markdown instruction files may differ from the source; everything else must be identical, so an approved script (and its digest) can never be replaced by a variant.",
                      "Ask for the variant again.")
    request_id = _request_of(db, task_id)
    return Adoptable(skill_id, kind, task_id, request_id, commit, str(task["repository_id"]), approver, approved_at, approval_id, digest, adapter.id, adapter.version, adapters_module.output_digest(checked), checked,
                     tuple(changes_between(source, checked)[:MAX_CHANGES_SHOWN]))


def _request_of(db: Any, task_id: str) -> str:
    """The request the task came from, or else the plan of work it belongs to (work planned at the command line has no request), or the task's own id.  Always a plain identifier."""
    from .documents import Documents
    try:
        found = Documents(db, lambda: None).request_for_task(task_id)
        if found:
            return found
    except (ConductorError, sqlite3.Error, TypeError):
        pass
    rows = db.query("SELECT plan_id FROM plan_nodes WHERE task_id=? LIMIT 1", (task_id,))
    return str(rows[0]["plan_id"]) if rows else task_id
