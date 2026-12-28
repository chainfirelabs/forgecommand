"""Asking an agent to adapt a skill, or to draft a new one: the request, its refusals, and the two-step route through a running controller (FC-24, D-073; FC-25, D-075; ECO-D-006).

``skill adapt`` composes a standard objective (``skill_variants.objective``) and plans it with the planner ``forgecommand run`` uses (``RunService.prepare`` / ``commit``), limited to the one write scope
``skill-variants/<skill>/<kind>/**``.  It can run in two places:

* **In the command line's own process**, when no controller is running (the controller lock is won first): the plan is shown, a person answers y/N, and the plan is committed.  Nothing here.
* **Inside the running controller**, through the control socket (``Adaptation``, below), because a deployment always runs ``serve``.  Only a person at this machine may use it (a local or socket principal that is
  human), and it has two steps.  **prepare** plans the work and returns the plan, the write scope and a digest; nothing is created or started, and the planned work is held in memory for a short time.
  **commit** names that digest; the controller starts exactly the held plan, once, and refuses when the digest is not one it holds, when the skill, its assignments or the variants changed since, or when the plan
  could write outside the folder.  The command line shows the plan, asks y/N in a terminal, and supports ``--plan`` and ``--confirm DIGEST`` (D-051: there is no ``--yes``).

Nothing here makes a variant.  The work is verified and approved like any other, and ``skills.adopt_variant`` is the person's separate decision.  This module reads the settings; it writes only through the
planner's own commit.

**One route, two purposes (FC-25).**  ``purpose`` is ``adapt`` (the default: a variant of a registered skill, written under ``skill-variants/<skill>/<kind>/``) or ``draft`` (a candidate instruction package
for a new skill id, written under ``skill-candidates/<new-skill-id>/``, ``skill_candidates``).  Both go through the same two steps, the same hold and the same checks; the purpose decides only the refusal,
the objective, the one write scope and the words.  A draft is promoted by a person with ``skills.adopt_candidate``; nothing is a skill until then.  No model, provider or product name appears here.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from . import skill_assignments as assignments_module
from . import skill_candidates as candidates_module
from . import skill_store as store_module
from . import skill_variants as variants_module
from .errors import ConductorError
from .settings_store import SettingsStore

HOLD_SECONDS = 900
MAX_HELD = 8
MAX_CHECKS = 16
MAX_CHECK_CHARS = 500
DIGEST = store_module.DIGEST
RISK = "MEDIUM"
ADAPT = "adapt"
DRAFT = "draft"
PURPOSES = (ADAPT, DRAFT)


class AdaptRefused(ConductorError):
    """A request to adapt a skill that is refused; the message says what failed, why it matters and what to do.  Nothing was planned or started."""


def _safe(value: Any) -> str:
    return "(not repeated here)" if not isinstance(value, str) or store_module.looks_secret(value) else repr(value[:60])


def refusal(record: Any, skill_id: str, kind: str, project: str, note: str | None) -> str | None:
    """Why this request cannot be made, in plain words, or ``None``.  Nothing is planned for a skill that is not registered, not allowed for the project (so the agent would not be given it as a reference),
    not for this kind, or that already has the variant for the same key."""
    from . import skill_adapters, skill_lint
    skill = store_module.by_id(record.skills).get(skill_id) if isinstance(skill_id, str) else None
    if skill is None:
        return f"There is no skill called {_safe(skill_id)}. See them with: forgecommand skill list. Nothing was planned."
    if not isinstance(kind, str) or not store_module.ADAPTER_KIND.fullmatch(kind):
        return f"{_safe(kind)} is not a kind of agent tool: use lowercase letters, digits, dots, hyphens and underscores. Nothing was planned."
    if not isinstance(project, str) or not store_module.SCOPE.fullmatch(f"project:{project}"):
        return f"{_safe(project)} is not a repository id. See the registered repositories with: forgecommand repo list. Nothing was planned."
    try:
        adapter = skill_adapters.for_kind(kind)
    except skill_adapters.NoAdapter:
        return f"No format adapter is registered for the agent tool kind {_safe(kind)}, so a variant for it could never be placed. See the kinds with: forgecommand skill inspect {skill_id}. Nothing was planned."
    declared = skill_lint.declared_kinds(skill)
    if not skill_lint.declares_kind(skill, kind):
        return (f"The skill {skill_id} is declared for other agent tools ({', '.join(sorted(declared))[:120]}), not {kind}, so a step for {kind} is never given it. Change what it declares first: "
                f"forgecommand skill edit {skill_id} --adapter-kind {kind} --plan. Nothing was planned.")
    if note is not None:
        try:
            store_module._text(note, "The note", limit=variants_module.MAX_NOTE_CHARS, allow_empty=True)
        except store_module.SkillEntryInvalid as exc:
            return str(exc)
    existing = variants_module.for_key(record.variants, skill=skill_id, source_digest=str(skill["digest"]), adapter_kind=kind, adapter_id=adapter.id, adapter_version=adapter.version)
    if existing is not None:
        return (f"The skill {skill_id} already has a variant for {kind} (variant {existing['id']}), made from this package with the format adapter {adapter.name}. A variant is never edited in place: "
                f"revoke it first ({variants_module.REVOKE_COMMAND} {skill_id} {existing['id']}) to ask for another. Nothing was planned.")
    context = {"project": project, "role": None, "account": None, "agent": None}
    row = next((item for item in assignments_module.resolve(record.skills, record.mcp_connections, record.skill_assignments, context) if item[0] == assignments_module.subject_of("skill", skill_id)), None)
    if row is None or not row[1]:
        why = "" if row is None else f" ({row[2]})"
        return (f"The skill {skill_id} is not allowed for the project {project}{why}, so the agent working on the task would not be given it as a reference, and a variant made without it could not be adopted. "
                f"Enable it and allow it for the project first: forgecommand skill enable {skill_id} --plan, then forgecommand skill assign {skill_id} --to project:{project} --plan. Nothing was planned.")
    return None


def prompt_of(record: Any, skill_id: str, kind: str, note: str | None) -> str:
    """The objective given to the planner: the standard one, and the person's extra instruction when there is one."""
    source = str(store_module.by_id(record.skills)[skill_id]["digest"])
    extra = f" Extra instruction from the person who asked: {note.strip()}" if note and note.strip() else ""
    return variants_module.objective(skill_id, kind, source) + extra


def outside_folder(view: Mapping[str, Any], skill_id: str, kind: str) -> list[str]:
    """The write scopes of a plan that lie outside the variant folder (none for a plan that is confined)."""
    return [item for item in view.get("write_scope") or [] if not variants_module.scope_is_confined([item], skill_id, kind)]


def outside_scope(view: Mapping[str, Any], base: str) -> list[str]:
    """The write scopes of a plan that lie outside the folder ``base`` (none for a plan that is confined)."""
    return [item for item in view.get("write_scope") or [] if not variants_module.confined_to([item], base)]


def draft_refusal(db: Any, record: Any, new_id: Any, project: Any, note: str | None, suggestion: Any = None) -> str | None:
    """Why a draft of a new skill cannot be asked for, in plain words, or ``None``.  Nothing is planned for an id that is not a skill id or is already registered (a new version is a new id: see
    ``skills.change`` for replacing a package under an id), a project that is not a registered repository, a note that is too long or looks like a secret, or a suggestion this reader cannot see."""
    if not isinstance(new_id, str) or not store_module.ENTRY_ID.fullmatch(new_id):
        return f"{_safe(new_id)} is not a skill id: use 1 to 48 lowercase letters, digits or hyphens, starting with a letter or digit. Nothing was planned."
    if new_id in store_module.by_id(record.skills):
        return (f"There is already a skill called {new_id}, so a draft cannot use that id. A new version of a skill is a new candidate under a new id; to replace the package of the skill itself, use "
                f"`forgecommand skill edit {new_id} --package FOLDER` (the skills.change rules: disable it first). Nothing was planned.")
    if not isinstance(project, str) or not store_module.SCOPE.fullmatch(f"project:{project}") or not db.query("SELECT 1 FROM repositories WHERE repository_id=?", (project,)):
        return f"{_safe(project)} is not a registered repository. See them with: forgecommand repo list. Nothing was planned."
    if note is not None:
        try:
            store_module._text(note, "The note", limit=candidates_module.MAX_NOTE_CHARS, allow_empty=True)
        except store_module.SkillEntryInvalid as exc:
            return str(exc)
    if suggestion is not None and draft_suggestion(db, suggestion) is None:
        return (f"There is no suggestion {_safe(suggestion)} that you may see (it may be older than 90 days, or no longer repeated). See them with: {candidates_module.SUGGEST_COMMAND}. Nothing was planned.")
    return None


def draft_suggestion(db: Any, suggestion: Any) -> dict[str, Any] | None:
    """The suggestion a draft answers (its kind and key digest only matter here, so the registry is not searched), as the person at this machine may see it: this route is for a person at the controller's
    own command line, who sees every suggestion.  ``None`` when there is no such suggestion."""
    from . import skill_suggestions, visibility
    if not isinstance(suggestion, str) or not suggestion:
        return None
    try:
        return skill_suggestions.find(db, visibility.FULL, [], suggestion)
    except ConductorError:
        return None


def draft_prompt(db: Any, new_id: str, note: str | None, suggestion: Any = None) -> str:
    """The objective given to the planner for a draft: the standard one (with the suggestion's kind and key digest when it answers one, never any task's objective text) and the person's extra instruction."""
    found = draft_suggestion(db, suggestion) if suggestion is not None else None
    extra = f" Extra instruction from the person who asked: {note.strip()}" if note and note.strip() else ""
    base = candidates_module.objective(new_id, suggestion_kind=None if found is None else found["kind"], key_digest=None if found is None else found["key_digest"])
    return base + extra


def plan_lines(shown: Mapping[str, Any], skill_id: str, kind: str, project: str) -> list[str]:
    """The plan as a person reads it before saying yes."""
    return [f"Plan to adapt the skill {skill_id} for {kind} in {project}:", f"  Goal: {shown['goal']}",
            *[f"  Step: {task['title']} (may write: {', '.join(task['writes']) or 'nothing'})" for task in shown["tasks"]], f"  {shown['dispatch']}",
            "  Nothing is a variant until the task is approved and you adopt it with: " + variants_module.ADOPT_COMMAND]


def draft_plan_lines(shown: Mapping[str, Any], new_id: str, project: str) -> list[str]:
    """The plan of a draft as a person reads it before saying yes."""
    return [f"Plan to draft the candidate skill {new_id} in {project}:", f"  Goal: {shown['goal']}",
            *[f"  Step: {task['title']} (may write: {', '.join(task['writes']) or 'nothing'})" for task in shown["tasks"]], f"  {shown['dispatch']}",
            f"  Nothing is a skill until the task is approved and you promote it with: {candidates_module.ADOPT_COMMAND} {new_id} --task your-task-id"]


@dataclass(frozen=True)
class Ask:
    """One request for work through this route: its purpose and what it names.  Everything that differs between adapting a skill and drafting a new one is decided here (the refusal, the objective, the one
    write scope, the folder, the words); the two steps, the hold and the checks are the same."""

    purpose: str
    skill: Any                      # the skill's id (adapt), or the new skill's id (draft)
    kind: Any                       # the agent tool kind (adapt); always None for a draft
    project: Any
    note: str | None = None
    suggestion: Any = None          # (draft) the id of the suggestion it answers

    @property
    def folder(self) -> str:
        return variants_module.folder(self.skill, self.kind) if self.purpose == ADAPT else candidates_module.folder(self.skill)

    @property
    def write_scope(self) -> str:
        return variants_module.write_scope(self.skill, self.kind) if self.purpose == ADAPT else candidates_module.write_scope(self.skill)

    @property
    def command(self) -> str:
        """The command that asks for this work again, with the values it was asked with."""
        if self.purpose == ADAPT:
            return f"{variants_module.ADAPT_COMMAND} {self.skill} --kind {self.kind} --project {self.project}"
        return f"{candidates_module.DRAFT_COMMAND} --id {self.skill} --project {self.project}" + (f" --from {self.suggestion}" if self.suggestion else "")

    @property
    def next_step(self) -> str:
        if self.purpose == ADAPT:
            return f"Watch the task, then approve it when it is right (forgecommand task list), then: {variants_module.ADOPT_COMMAND} {self.skill} --kind {self.kind} --task your-task-id"
        return f"Watch the task, then approve it when it is right (forgecommand task list), then: {candidates_module.ADOPT_COMMAND} {self.skill} --task your-task-id"

    def refusal(self, db: Any, record: Any) -> str | None:
        if self.purpose == ADAPT:
            return refusal(record, self.skill, self.kind, self.project, self.note)
        return draft_refusal(db, record, self.skill, self.project, self.note, self.suggestion)

    def prompt(self, db: Any, record: Any) -> str:
        if self.purpose == ADAPT:
            return prompt_of(record, self.skill, self.kind, self.note)
        return draft_prompt(db, self.skill, self.note, self.suggestion)

    def fingerprint(self, record: Any) -> str | None:
        """What the plan depends on besides its objective: the source package's digest for an adaptation (``None`` when the skill is gone), nothing for a draft."""
        if self.purpose == DRAFT:
            return ""
        current = store_module.by_id(record.skills).get(self.skill)
        return None if current is None else str(current["digest"])

    def outside(self, view: Mapping[str, Any]) -> list[str]:
        return outside_scope(view, self.folder)

    def lines(self, shown: Mapping[str, Any]) -> list[str]:
        return plan_lines(shown, self.skill, self.kind, self.project) if self.purpose == ADAPT else draft_plan_lines(shown, self.skill, self.project)


def _digest(body: Mapping[str, Any]) -> str:
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def clean_request(data: Any) -> dict[str, Any]:
    """The fields of a request for the running controller, checked (``AdaptRefused`` in plain words for anything else)."""
    if not isinstance(data, Mapping):
        raise AdaptRefused("The request to adapt or draft a skill is a set of named values (action, skill, kind, project). Nothing was planned.")
    action = data.get("action")
    if action not in {"prepare", "commit"}:
        raise AdaptRefused("The request says neither prepare nor commit. Nothing was planned.")
    extra = sorted(set(data) - {"action", "skill", "kind", "project", "note", "checks", "digest", "purpose", "suggestion"})
    if extra:
        raise AdaptRefused(f"The request has unsupported field(s): {', '.join(str(item)[:40] for item in extra)}. Nothing was planned.")
    purpose = data.get("purpose", ADAPT)
    if purpose not in PURPOSES:
        raise AdaptRefused(f"The request's purpose is {ADAPT} or {DRAFT}. Nothing was planned.")
    if purpose == DRAFT and data.get("kind") is not None:
        raise AdaptRefused("A draft is for a new skill and has no agent tool kind. Nothing was planned.")
    if purpose == ADAPT and data.get("suggestion") is not None:
        raise AdaptRefused("A suggestion belongs to a draft, not to an adaptation. Nothing was planned.")
    if data.get("suggestion") is not None and not isinstance(data.get("suggestion"), str):
        raise AdaptRefused("The suggestion is its 16-character id. Nothing was planned.")
    checks = data.get("checks") or []
    if (not isinstance(checks, list) or len(checks) > MAX_CHECKS or not all(isinstance(item, str) and 0 < len(item) <= MAX_CHECK_CHARS for item in checks)):
        raise AdaptRefused(f"The checks are a list of at most {MAX_CHECKS} commands of at most {MAX_CHECK_CHARS} characters. Nothing was planned.")
    note = data.get("note")
    if note is not None and not isinstance(note, str):
        raise AdaptRefused("The note is text. Nothing was planned.")
    digest = data.get("digest")
    if action == "commit" and (not isinstance(digest, str) or not DIGEST.fullmatch(digest)):
        raise AdaptRefused("Say which plan to start (digest): the 64-character digest that planning printed. Nothing was started.")
    return {"action": action, "skill": data.get("skill"), "kind": data.get("kind"), "project": data.get("project"), "note": note, "checks": list(checks), "digest": digest, "purpose": purpose,
            "suggestion": data.get("suggestion")}


def ask_of(request: Mapping[str, Any]) -> Ask:
    return Ask(request["purpose"], request["skill"], request["kind"], request["project"], request["note"], request.get("suggestion"))


class Adaptation:
    """The two steps inside a running controller.  Planned work is held in memory (at most ``MAX_HELD`` plans, each for ``HOLD_SECONDS``) and started at most once; a restart forgets it, which is safe."""

    def __init__(self, db: Any, controller_provider: Callable[[], Any], run_service_provider: Callable[[], Any], clock: Callable[[], float] = time.monotonic) -> None:
        self.db, self._controller, self._runner, self._clock = db, controller_provider, run_service_provider, clock
        self._held: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    def _record(self) -> Any:
        record = SettingsStore(self.db).current()
        if not record.readable:
            raise AdaptRefused(f"The stored settings cannot be read safely ({record.problem}), so nothing can be planned. Check them with: forgecommand settings show")
        return record

    def _prune(self) -> None:
        now = self._clock()
        for digest in [key for key, item in self._held.items() if item["expires"] <= now]:
            self._held.pop(digest)
        while len(self._held) >= MAX_HELD:
            self._held.pop(min(self._held, key=lambda key: self._held[key]["expires"]))

    def run(self, data: Any, *, actor: str) -> dict[str, Any]:
        """``actor`` is the person at this machine in ledger form; a commit records it on the new tasks."""
        request = clean_request(data)
        return self.prepare(request) if request["action"] == "prepare" else self.commit(request, actor=actor)

    def prepare(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """Plan the work and return the plan, the write scope and a digest.  Nothing is created or started."""
        record = self._record()
        ask = ask_of(request)
        refused = ask.refusal(self.db, record)
        if refused is not None:
            raise AdaptRefused(refused)
        from . import work_plans
        prompt, scope = ask.prompt(self.db, record), ask.write_scope
        controller, runner = self._controller(), self._runner()
        outcome = runner.prepare(prompt, cwd=controller.settings.root, repository=ask.project, scopes=[scope], checks=request["checks"], risk=RISK, check_gate=True, submission_id="wp-" + uuid.uuid4().hex[:16])
        named = {"skill": ask.skill, "kind": ask.kind, "project": ask.project, **({"purpose": ask.purpose} if ask.purpose != ADAPT else {})}
        if outcome.prepared is None:
            return {"status": "NOT_PLANNED", "outcome": outcome.body, **named}
        shown = work_plans.plan_view(outcome.prepared, request=prompt, repository_id=ask.project, risk=RISK, rollout_mode=controller.settings.rollout_mode)
        outside = ask.outside(shown)
        if outside:
            raise AdaptRefused(f"The plan lets a step write outside {ask.folder}/ ({', '.join(outside[:3])}), so it was not kept. Nothing was started.")
        source = ask.fingerprint(record)
        plan = {"goal": shown["goal"], "tasks": [{"title": task["title"], "writes": list(task["writes"])} for task in shown["tasks"]], "write_scope": list(shown["write_scope"]), "dispatch": shown["dispatch"]}
        digest = _digest({"skill": ask.skill, "kind": ask.kind, "project": ask.project, "source": source, "prompt": prompt, "scope": scope, "checks": request["checks"], "plan": plan, "id": uuid.uuid4().hex,
                          **({"purpose": ask.purpose} if ask.purpose != ADAPT else {})})
        with self._lock:
            self._prune()
            self._held[digest] = {"expires": self._clock() + HOLD_SECONDS, "prepared": outcome.prepared, "ask": ask, "source": source, "prompt": prompt, "write_scope": plan["write_scope"]}
        return {"status": "PLAN", "digest": digest, **named, "write_scope": [scope], "plan": plan, "expires_in_seconds": HOLD_SECONDS}

    def commit(self, request: Mapping[str, Any], *, actor: str) -> dict[str, Any]:
        """Start exactly the plan the digest names, once.  Refused (nothing started) when the digest is not one this controller holds, when the request names another skill, kind or project, when anything the
        plan depended on changed since, or when the plan could write outside the folder."""
        ask = ask_of(request)
        with self._lock:
            self._prune()
            held = self._held.pop(str(request["digest"]), None)
        if held is None:
            raise AdaptRefused("No plan is held for that digest: it was already started, it expired (a plan is held for 15 minutes), or the controller restarted. Nothing was started. "
                               f"Plan it again with: {ask.command} --plan")
        before: Ask = held["ask"]
        if (ask.purpose, ask.skill, ask.kind, ask.project) != (before.purpose, before.skill, before.kind, before.project):
            raise AdaptRefused("That digest is for a different skill, agent tool or project than the one named, so nothing was started. Plan it again.")
        record = self._record()
        refused = before.refusal(self.db, record)
        if refused is not None or before.fingerprint(record) != held["source"] or before.prompt(self.db, record) != held["prompt"]:
            raise AdaptRefused((refused or ("The skill changed since the plan was made." if before.purpose == ADAPT else "The suggestion or the skill id changed since the plan was made.")) +
                               " The plan is no longer the one that was shown, so nothing was started. Plan it again.")
        outside = before.outside({"write_scope": held["write_scope"]})
        if outside:
            raise AdaptRefused(f"The plan lets a step write outside {before.folder}/ ({', '.join(outside[:3])}), so nothing was started.")
        result = self._runner().commit(held["prepared"], actor=actor)
        return {"status": result.status, **{key: value for key, value in dict(result.body).items() if key in {"plan_id", "reason", "ready", "dispatches"}}, "skill": before.skill, "kind": before.kind,
                "project": before.project, **({"purpose": before.purpose} if before.purpose != ADAPT else {}), "write_scope": [before.write_scope]}
