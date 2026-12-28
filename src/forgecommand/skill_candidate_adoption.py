"""Promoting a candidate skill: what a person is asked to decide, and every check behind it (FC-25, D-075, ECO-D-006).

An agent writes the files of a candidate under ``skill-candidates/<new-skill-id>/`` as ordinary work (a request, a confirmed plan, sandboxed work, the controller's verification, a person's approval of the
task).  Nothing is a skill until a person **promotes** it.  ``inspect`` is the one place that judges whether an approved task can be promoted, and it is used three times with the same answer, exactly as
``skill_variant_adoption.inspect`` is for a variant: to bind the precondition digest (``facts``), to show the person what they are deciding (``preview``) and again, under the execution lock, immediately
before anything is stored (``execute``).  The approval checks, the Git reads and the confinement rule are the variant feature's own (``skill_variant_adoption``, ``skill_variants.confined_to``), reused here
and parameterised by the folder; nothing is copied.

* **The task was approved by a person, for the candidate the controller verified** (``skill_variant_adoption._approval`` and ``_verified_candidate``): an older candidate, a result the controller did not
  verify, or an approval made by automation is refused.
* **The task could write only the candidate folder** (``skill_candidates.scope_is_confined``), and the controller enforced that at verification.
* **The files are read from the Git objects of the approved commit**, under that folder, never from a working copy: an edit made after the approval changes nothing.
* **The candidate rule holds** (``skill_candidates.candidate_facts``): every file outside ``fixtures/`` is Markdown, ``SKILL.md`` has front matter with a ``name`` and a ``description``, any fixtures parse, and
  the files are a skill package (``skill_store.checked_files``: UTF-8 text, the size limits, no secret).
* **The id is not registered.**  A new version is a new candidate under a new id: promoting under an id that is registered is refused, in words that name ``skills.change``.

Every refusal is plain words that say what failed, why it matters and what to do, and nothing is stored.  Reading only: this module writes nothing.  No model, provider or product name appears here.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

from . import skill_candidates as candidates_module
from . import skill_store as store_module
from . import skill_variant_adoption as adoption
from .skill_variant_adoption import VariantRefused

NOUN = "candidate skill"
MAX_FILES = store_module.MAX_FILES


class CandidateNotPromotable(VariantRefused):
    """A candidate that cannot be promoted; the message says what failed, why it matters and what to do.  Nothing was stored."""


@dataclass(frozen=True)
class Promotable:
    """What an approved task offers: everything the person decides on, and everything the controller stores."""

    skill_id: str
    task_id: str
    request_id: str
    candidate_sha: str
    repository_id: str
    approver: str
    approved_at: str
    approval_id: int
    package_digest: str
    name: str
    description: str
    rows: tuple[dict[str, Any], ...]
    fixtures: tuple[str, ...]
    files: Mapping[str, bytes] = field(repr=False)

    def facts(self) -> dict[str, Any]:
        """What binds a precondition digest: the task, the approval record, the candidate and the package digest (never file contents)."""
        return {"task": self.task_id, "request": self.request_id, "candidate": self.candidate_sha, "approver": self.approver, "approved_at": self.approved_at, "approval": self.approval_id,
                "package": self.package_digest, "project": self.repository_id}


def _refuse(what: str, why: str, todo: str) -> CandidateNotPromotable:
    return CandidateNotPromotable(f"{what} {why} {todo} Nothing was stored.")


def inspect(db: Any, record: Any, skill_id: str, task_id: str) -> Promotable:
    """Everything that must hold for a person to promote the candidate an approved task wrote, or ``CandidateNotPromotable`` in plain words.  Reads the controller's records and Git objects; writes nothing."""
    if not isinstance(skill_id, str) or not store_module.ENTRY_ID.fullmatch(skill_id):
        raise _refuse(f"{store_module._echo(skill_id, 60)} is not a skill id.", "A skill id is 1 to 48 lowercase letters, digits or hyphens, starting with a letter or digit.", "Use the id the candidate was drafted under.")
    if skill_id in store_module.by_id(record.skills):
        raise _refuse(f"There is already a skill called {skill_id}.", "In this release a candidate is promoted under a new id: a new version is a new candidate with a new id, and the package of a skill that exists is replaced "
                      "only through skills.change.", f"Draft the new version under another id ({candidates_module.DRAFT_COMMAND} --id your-new-skill-id --project your-repository), or replace the package with: "
                      f"forgecommand skill edit {skill_id} --package FOLDER (disable the skill first).")
    task = adoption._task(db, task_id)
    if not candidates_module.scope_is_confined(adoption._scopes(task), skill_id):
        raise _refuse(f"The task {task_id} was not limited to the folder {candidates_module.folder(skill_id)}/ (every write scope must lie inside it).",
                      "A candidate is promoted only from work that could change nothing else.", f"Ask for the draft with: {candidates_module.DRAFT_COMMAND} --id {skill_id} --project {task['repository_id']}.")
    attempt = adoption._attempt(db, task_id, NOUN)
    approver, approved_at, commit, approval_id = adoption._approval(db, task_id, NOUN)
    adoption._verified_candidate(attempt, commit, approved_at, task_id)
    files = adoption._read_folder(db, str(task["repository_id"]), commit, candidates_module.folder(skill_id), task_id, NOUN)
    try:
        checked = store_module.checked_files(files)
    except store_module.SkillStoreRefused as exc:
        raise _refuse("The candidate's files are not a skill package:", str(exc).replace(" Nothing was stored.", ""), "Ask for the draft again.") from None
    try:
        facts = candidates_module.candidate_facts(checked)
    except store_module.SkillEntryInvalid as exc:
        raise CandidateNotPromotable(str(exc)) from None
    from . import skill_adapters
    return Promotable(skill_id, task_id, adoption._request_of(db, task_id), commit, str(task["repository_id"]), approver, approved_at, approval_id, skill_adapters.output_digest(checked),
                      facts["name"], facts["description"], tuple(facts["files"]), tuple(facts["fixtures"]), checked)
