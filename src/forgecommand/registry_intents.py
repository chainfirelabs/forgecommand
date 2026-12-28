"""The skill and tool-server registry changes and assignments (FC-20.1 to FC-20.3, D-050, D-051, D-052, ECO-D-006).

Twelve ordinary intents, six for skills (``skills.add|change|remove|assign|unassign|validate``) and six for tool-server connections (``mcp.add|change|remove|assign|unassign|probe``).  Each has a preview, a precondition digest and the
usual audit rows, and (all but ``skills.validate``) edits the settings document: ``skills.registry``, ``mcp.connections`` and (assign, unassign) ``capabilities.assignments``.  Enable and disable are
the ``change`` intents with a ``status``; there is no other way to set a status, and ``validated`` stays reserved and unused: the lint (FC-20.5a, ``skill_lint``) never changes a status.

``skills.validate`` (FC-20.5a) checks a skill's package against every configured kind of agent tool whose identity is known and keeps the verdicts.  It writes operational evidence only (the
verdict rows), never a setting, and it has the rights of ``skills.change``.  ``skills.add`` and ``skills.change`` do the same for the new package or declarations when they are carried out; a
registration is never refused or undone by a lint (a failing verdict only means a step is not given the skill until it is fixed).

``mcp.probe`` (FC-20.5b) is the one registry intent that reaches the network, and only through ``mcp_probe``: the controller asks an address-reached connection which tools it lists (initialize,
initialized, tools/list; never a tool call) and keeps a health row.  Its network work is done in ``prepare`` (before the execution lock is taken, as the identity-provider test is), after the
request has been authorized, and ``execute`` records the row; it changes no setting and has exactly the rights of ``mcp.change`` (a connection that names a stored key is any operator's, with edit on its project where it is limited to one: D-086).
``mcp.change`` with ``accept_tools`` copies the tools of the latest successful probe of the entry's current address into ``declared_tools`` (the only way they are set); it is bound by its
precondition digest to that probe.  ``mcp.change`` with ``read_only_tools`` (FC-20.4b1) replaces the administrator's marks of which accepted tools only read; it needs an administrator at every scope, takes no other
value, and records a statement the controller cannot check (agents whose step is assigned the connection can call a marked tool through the controller's gateway).  A changed address clears the marks with the declared tools; accepting tools keeps a mark only on a tool still accepted.

``skills.approve_command`` and ``skills.revoke_command`` (FC-23.1, D-070; FC-25.2, D-086) record or withdraw an operator's approval that an agent may run one exact script of one exact package, under argument
templates, inside the networkless command sandbox (``skill_commands``; the setting ``skills.command_approvals``).  Any operator may approve.  At the controller's own command line or control socket the
operating-system account is the proof; **over the network** the request carries a fresh, single-use step-up proof (``step_up``, ``params.step_up``) that ``IntentService._registry_execute`` consumes first.
Revoking only narrows, so any operator may revoke over the network with no proof.  Neither changes the command policy: the approval is frozen into an attempt's packet and applied there (``skill_loading``, ``runtime.acp``).

* **Operator changes, with administrator exceptions.**  Who may send one is judged from the *stored* entry, before and after the change (``IntentService._registry_refusal``): an installation-wide (deployment) item,
  or a connection that names a stored key, is any operator's (an active account of role operator or admin); an item limited to one project is managed by whoever may edit that project (an administrator account by its own rights on the project, or else through its admin session: ECO-D-215).  Stored keys,
  the enable override and a tool server's program stay with administrators.  This module only says what each request touches (``needed``).
* **Recording, not permission.**  Nothing here loads a skill or starts a command, and nothing but ``mcp.probe`` reaches an address or reads a key.  An assignment is only a record that a later release (FC-20.4) reads through the
  pure resolver in ``skill_assignments``.  A change names a package that is already in the skill store (by digest) or a stored key (by name); the settings store judges both.
* **The owner is the submitting principal**, and never changes afterwards.
* **The program a tool server runs is workstation-only**, like the program of a model connection: the argument list of a ``managed-stdio`` connection is accepted only from the workstation, because it
  decides what the controller would start.
* **A package change is deliberate.**  A skill that is enabled (or validated) must be disabled before its package is replaced, so a decision about some content never silently covers other content.
* **The precondition digest binds the exact request.**  Its facts hold the settings version, the entry as it is now, and a digest of the parameters, so a digest from one plan cannot confirm another
  command or a changed registry.
* **An item cannot be removed while assignments name it** (the settings store refuses, naming the command that unassigns).

``skills.adopt_variant`` and ``skills.revoke_variant`` (FC-24, D-073) record or withdraw a person's decision that an agent-written **derived variant** of a skill, for one kind of agent tool, is what steps for that kind
are given (``skill_variants``; the setting ``skills.variants``).  Adopting reads the files from the approved candidate commit in Git, never from a working copy, and judges the whole chain again at execute
(``skill_variant_adoption``: a person approved the task, the task could write only the variant folder, it was given the source at its current digest, the variant rule holds).  The rights are those of the
skill (any operator for a deployment-wide skill, edit on the project for a project-limited one) **and** at least the approve level on the task's project (``IntentService._registry_refusal``); a person only,
never automation.  The network is allowed for both: adopting records a decision about content a person already approved, and revoking only narrows.  Neither changes an assignment, an approval or the sandbox.

``skills.adopt_candidate`` (FC-25, D-075) promotes a **candidate instruction package** an agent drafted under ``skill-candidates/<new-skill-id>/`` into the registry.  It is the only way a package enters the
store other than a local upload (the D-051 amendment): from a **person-approved candidate commit**, read from Git at execute and judged again under the execution lock (``skill_candidate_adoption``).  The entry
is ``registered`` (never enabled, never assigned), declares no programs or tools, is limited to the task's project and is owned by the person who promoted it; promoting grants nothing.  The rights are those of a
project-limited skill (edit on the task's project, or an administrator) **and** at least the approve level on that project; a person only.  ``skills.change`` that enables an entry whose provenance is
``agent-created`` needs a current passing fixture run for its package, or an administrator's recorded ``override_reason`` (``skill_candidates.enable_gate``); an imported skill is not judged by that rule.

Built by ``IntentService`` (``registry_intents``), which supplies the database, the clock, the registered repositories and the skill store.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
from datetime import UTC
from types import SimpleNamespace
from typing import Any, Mapping
from urllib.parse import urlsplit

from . import accounts as acc
from . import key_rules
from .machines import LOCAL_MACHINE_ID
from . import skill_assignments as assignments_module
from . import skill_candidates as candidates_module
from . import skill_commands as commands_module
from . import skill_store as skill_module
from . import skill_variants as variants_module
from . import starter_skills
from .admin_errors import AdminError, AdminInvalid
from .errors import ConductorError
from .settings_store import COMMAND_APPROVALS, MCP_CONNECTIONS, OUTDATED, SKILL_ASSIGNMENTS, SKILLS_REGISTRY, VARIANTS, SettingsError, SettingsStore

VERBS = ("add", "change", "remove", "assign", "unassign")
COMMAND_VERBS = ("approve_command", "revoke_command")     # FC-23.1: approving (or revoking) that an agent may run one script of a skill
VARIANT_VERBS = ("adopt_variant", "revoke_variant")       # FC-24: adopting (or revoking) an agent-written derived variant of a skill for one kind of agent tool
CANDIDATE_VERBS = ("adopt_candidate",)                    # FC-25: promoting an agent-drafted candidate instruction package into the registry (registered only: not enabled, not assigned)
STARTER_VERBS = ("add_starter",)                          # FC-45: turning on a starter skill the product ships (an administrator's; one settings write: the entry and one allow assignment)
SKILL_VERBS = (*VERBS, "validate", *COMMAND_VERBS, *VARIANT_VERBS, *CANDIDATE_VERBS, *STARTER_VERBS)
MCP_VERBS = (*VERBS, "probe")
ASSESSMENT_VERBS = ("add", "change", "remove", "probe")    # FC-27.1: the security-assessment connections (assessment_intents)
SKILL_INTENTS = tuple(f"skills.{verb}" for verb in SKILL_VERBS)
MCP_INTENTS = tuple(f"mcp.{verb}" for verb in MCP_VERBS)
ASSESSMENT_INTENTS = tuple(f"assessments.{verb}" for verb in ASSESSMENT_VERBS)
REGISTRY_INTENTS = frozenset(SKILL_INTENTS + MCP_INTENTS + ASSESSMENT_INTENTS)
SCOPE = "work:submit"                   # the scope a device needs; the level on the item (administrator, or edit on its project) is judged by ``IntentService._registry_refusal``
NOTHING_WOULD_CHANGE = "Nothing would change."
SET_STATUSES = ("enabled", "disabled")
STAND_IN_OWNER = "local:uid:0"          # (a stand-in for checking fields on their own; the real owner is the principal who submits)
COMMAND_WORDS = ("The program a tool server runs can be set only at the workstation command line (forgecommand mcp add or edit, with the program after --), never from this page, "
                 "because it decides what the controller starts. Nothing was changed.")
SKILL_PARAMS = {
    "add": {"based_on", "name", "version", "digest", "adapter_kinds", "declared_tools", "declared_executables", "scope", "provenance", "upload_id", "upload_sha256", "plan_digest"},
    "change": {"based_on", "name", "version", "digest", "adapter_kinds", "declared_tools", "declared_executables", "status", "override_reason", "scope"},
    "remove": {"based_on"},
    "assign": {"based_on", "to", "effect"},
    "unassign": {"based_on", "to"},
    "validate": {"based_on"},
    "approve_command": {"based_on", "asset", "arguments", "note", "step_up"},
    "revoke_command": {"based_on", "approval"},
    "adopt_variant": {"based_on", "kind", "task_id", "note"},
    "revoke_variant": {"based_on", "variant"},
    "adopt_candidate": {"based_on", "task_id", "name", "note"},
    "add_starter": {"based_on", "id", "target"},
}
MCP_PARAMS = {
    "add": {"based_on", "name", "kind", "url", "command", "auth_key", "scope"},
    "change": {"based_on", "name", "url", "command", "auth_key", "status", "accept_tools", "read_only_tools"},
    "remove": {"based_on"},
    "assign": {"based_on", "to", "effect"},
    "unassign": {"based_on", "to"},
    "probe": {"based_on"},
}
ASSESSMENT_PARAMS = {
    "add": {"based_on", "name", "url", "auth_key", "targets", "profiles", "scope"},
    "change": {"based_on", "name", "url", "auth_key", "targets", "profiles", "scope", "status"},
    "remove": {"based_on"},
    "probe": {"based_on"},
}
UPLOAD_PURPOSE = "skills.add"            # PX-1e: the upload purpose is the intent type; ONE SKILL.md from the app (a folder skill stays `forgecommand skill add` and the folder)
UPLOAD_FIELDS = ("upload_id", "upload_sha256")
FOLDER_WORDS = "Skills with more than one file (scripts, references, fixtures) are added from the workstation with `forgecommand skill add` (example: forgecommand skill add /path/to/skill-folder)."
ONE_OR_OTHER_WORDS = ("Give either the package's digest (digest) or one uploaded SKILL.md file (upload_id and upload_sha256), not both and not neither: they are two ways to name the same package. "
                      + FOLDER_WORDS + " Nothing was changed.")
UPLOAD_CHANGED_WORDS = ("What the controller finds now is not what the preview showed (the settings, the skill or the uploaded file differ). Nothing was added and the uploaded file is kept until it expires. "
                        "Make a new preview and read it again.")
UPLOAD_STORE_WORDS = "The uploaded skill could not be stored unchanged, so nothing was added. The uploaded file is kept until it expires. Try again."
STARTER_TARGET_WORDS = ("Say who gets the starter skill (target): `deployment` for every agent task in this installation, or `project:REPOSITORY` for one registered project "
                        "(forgecommand repo list). There is no default. Nothing was changed.")
STARTER_WORDS = ("Written by the ForgeCommand team. Off until an administrator turns it on. Turning it on gives it to the agent tasks you choose (the whole installation or one project); it grants no permission.")
STARTER_CLASH_WORDS = "The id is already used by another skill; remove that one to use the starter."
MAX_SHOWN_TOOLS = 100
_SHOWN = 300
_PROOF = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


def _adapters() -> Any:
    """The skill format adapters (FC-23.2), imported when a check is made."""
    from . import skill_adapters
    return skill_adapters


def _lint() -> Any:
    """The skill lint module, imported when a check is made (it brings in the agent runtime, which the rest of this module has no need of)."""
    from . import skill_lint
    return skill_lint


def _probe() -> Any:
    """The tool-server probe module, imported when a probe or a health view needs it (it brings in the network client and the key store)."""
    from . import mcp_probe
    return mcp_probe


def split_intent(intent_type: str) -> tuple[str, str]:
    """``("skills" | "mcp", verb)`` of a registry intent's name."""
    which, _, verb = intent_type.partition(".")
    return which, verb


def _is_starter_entry(entry: Mapping[str, Any] | None, skill_id: str) -> bool:
    """Whether a registry entry is the turned-on form of the starter skill with this id (shipped provenance naming it), as opposed to another skill that happens to use the id."""
    provenance = entry.get("provenance") if isinstance(entry, Mapping) else None
    return isinstance(provenance, Mapping) and provenance.get("kind") == skill_module.SHIPPED_KIND and str(provenance.get("ref")).startswith(f"starter:{skill_id}@")


def _starter_description(files: Mapping[str, bytes]) -> str:
    """The description in a starter package's SKILL.md front matter (the first line of text if it has none), bounded."""
    text = files.get(skill_module.REQUIRED_FILE, b"").decode("utf-8", "replace")
    try:
        values, _problems = _lint().parse_front_matter(text)
    except ValueError:
        return ""
    return _bounded(str(values.get("description") or "").strip())


def _bounded(text: str) -> str:
    return text if len(text) <= _SHOWN else text[:_SHOWN - 3] + "..."


def request_digest(params: Mapping[str, Any]) -> str:
    """A digest of the request's parameters, so a precondition digest is bound to the exact command that was planned."""
    body = {name: value for name, value in params.items() if name not in ("actor", "step_up", "plan_digest")}          # (the plan digest is the confirm's own, computed from this digest; a step-up proof is single use and secret: it is not part of what a plan or a replay is bound to)
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")).hexdigest()


def _preview(title: str, changes: list[str], *, warnings: list[str] | None = None, blocked: str | None = None, confirm: str = "Confirm") -> dict[str, Any]:
    return {"title": title, "changes": changes, "warnings": list(warnings or []), "blocked": blocked, "ends_your_session": False, "confirm_label": confirm}


# ===================================================================================================== who may change what (pure)
def needed(before: Mapping[str, Any] | None, after: Mapping[str, Any] | None) -> tuple[str, tuple[str, ...]]:
    """What a change needs, judged from the item as it is stored (``before``) and as it would be left (``after``); either may be ``None`` (an addition has no before, a removal no after).

    ``("project", (ids...))`` when both states are limited to a project and name no key: edit on every project involved.  ``("operator", (ids...))`` (FC-25.2, D-086) when either state is
    installation-wide (deployment scope) or names a stored key: any operator's, and, for a state that is limited to a project, edit on that project as well (``ids``), so a project's item is never
    reached without the right on that project.  Anything that cannot be read (no state at all, a scope that is not a plain string, a key that is not a name) is administrator-level, ``("admin", ())``: fail closed."""
    states = [state for state in (before, after) if state is not None]
    if not states:
        return "admin", ()
    projects: list[str] = []
    operator = False
    for state in states:
        scope, key = state.get("scope"), state.get("auth_key")
        if not isinstance(scope, str) or not skill_module.SCOPE.fullmatch(scope) or not (key is None or isinstance(key, str)):
            return "admin", ()
        if key not in (None, ""):
            operator = True          # (the key must exist and allow the connection's host: judged where the key store is, ``key_problem``)
        if scope.startswith("project:"):
            if scope[len("project:"):] not in projects:
                projects.append(scope[len("project:"):])
        elif scope == "deployment":
            operator = True
        else:
            return "admin", ()
    return ("operator" if operator else "project"), tuple(projects)


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


class _WithCandidatePackage:
    """The skill store, plus one package that is not stored yet (read from the approved commit): ``read_package`` answers it by its digest; everything else is the store's own."""

    def __init__(self, store: Any, digest: str, files: Mapping[str, bytes]) -> None:
        self._store, self._digest, self._files = store, digest, files

    def read_package(self, digest: str) -> dict[str, bytes]:
        return dict(self._files) if digest == self._digest else self._store.read_package(digest)

    def has(self, digest: str) -> bool:
        return digest == self._digest or bool(self._store.has(digest))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._store, name)


class _Candidate:
    """A package that is not stored yet, as ``_registry_settings`` takes one (``package_digest``, ``files``): the one uploaded SKILL.md (PX-1e)."""

    def __init__(self, package_digest: str, files: Mapping[str, bytes]) -> None:
        self.package_digest, self.files = package_digest, files


class RegistryIntents:
    """The validators, facts, previews and executors of the ten registry intents, bound to one ``IntentService``."""

    def __init__(self, service: Any) -> None:
        self.service = service
        self.probe_seams: dict[str, Any] = {}               # (tests replace the name lookup, the certificate context and the cloud decision)
        self._prepared = threading.local()                    # the probe made before the execution lock, for the execute step of the same request
        self._adoption = threading.local()                    # the variant an approved task offers, as judged for this request (its files are stored only by execute)
        self._actor = threading.local()                       # who is acting and how they confirmed (FC-25.2), set by ``IntentService._registry_execute`` for the audit row of this request
        self._assessments: Any = None

    @property
    def assessments(self) -> Any:
        """The security-assessment connection intents (FC-27.1), which take every ``assessments.*`` request; imported when first needed (that module imports this one)."""
        if self._assessments is None:
            from .assessment_intents import AssessmentIntents
            self._assessments = AssessmentIntents(self.service)
        return self._assessments

    # ================================================================================================= small helpers
    def _person(self, principal: Any) -> str:
        """Who an entry names as its owner or approver: the principal's id, except for a password sign-in, whose principal id (``session:`` and a random number) is not a name for a person and looks like a
        secret to the settings' own checks; that is the account id (FC-25.2: the page is used through sign-ins)."""
        principal_id = str(getattr(principal, "principal_id", None) or STAND_IN_OWNER)
        if principal_id.startswith("session:"):
            account = acc.account_of_principal(self.db, principal_id)
            if account is not None:
                return str(account["account_id"])
        return principal_id

    def note_actor(self, facts: Mapping[str, Any] | None) -> None:
        """The facts about who acts that the settings audit row of this request adds (role, account, how they confirmed, the step-up id); ``None`` clears them.  Never a secret."""
        self._actor.value = None if facts is None else dict(facts)

    @property
    def db(self) -> Any:
        return self.service.db

    @staticmethod
    def _noun(which: str) -> str:
        return "skill" if which == "skills" else "tool-server connection"

    @staticmethod
    def _only(params: Mapping[str, Any], allowed: set[str]) -> None:
        extra = sorted(set(params) - allowed - {"actor"})
        if extra:
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. Allowed: {', '.join(sorted(allowed)) or 'none'}.")

    def _current(self) -> Any:
        return self.service.admin.settings.current()

    def _registry_settings(self, candidate: Any = None) -> SettingsStore:
        """A settings store that can check a skill's package against the skill store (the shared one has none).  ``candidate`` (an adoption's ``Adoptable``) lets a *preview* check a variant package that
        is not stored yet: it is stored only when the decision is carried out, so a preview writes nothing."""
        provider = self.service.skill_store
        store = provider() if provider is not None else None
        if store is not None and candidate is not None:
            store = _WithCandidatePackage(store, candidate.package_digest, candidate.files)
        return SettingsStore(self.db, clock=self.service._clock, skills=store)

    @staticmethod
    def _entries(record: Any, which: str) -> list[dict[str, Any]]:
        return record.skills if which == "skills" else record.mcp_connections

    # ================================================================================================= who may send what
    def command_refusal(self, intent_type: str, params: Mapping[str, Any], principal: Any) -> str | None:
        """The argument list of a tool server the controller would start is set only at the workstation.  (Approving a script is no longer refused over the network: it needs a step-up proof, which
        ``IntentService._registry_execute`` consumes; FC-25.2.)"""
        if intent_type in {"mcp.add", "mcp.change"} and params.get("command") not in (None, [], ()) and principal is not None and principal.auth_method not in {"local", "socket"}:
            return COMMAND_WORDS
        return None

    def needed_for(self, intent_type: str, target: str, params: Mapping[str, Any]) -> tuple[str, tuple[str, ...]]:
        """What this request needs (see ``needed``), from the stored entry and the request.  An item that is not stored, other than for an addition, is administrator-level, so a person who
        may not manage it is told the same as for one they may not see."""
        which, verb = split_intent(intent_type)
        if which == "assessments":
            return "admin", ()          # (FC-27.1: an entry always names a stored key, so every request about one is an administrator's; ``needed`` says the same for any entry that names a key)
        if not isinstance(params, Mapping):
            return "admin", ()
        if verb in STARTER_VERBS:
            return "admin", ()          # (FC-45: a starter skill is given to agent tasks, so turning one on is an administrator's decision, whoever it is for)
        if verb in COMMAND_VERBS:          # (FC-25.2: any operator may approve or revoke a script of a skill that is stored (the edit level on its project as well, for one limited to a project); one that is not stored is judged as an administrator's item)
            stored = skill_module.by_id(self._current().skills).get(target) if isinstance(target, str) else None
            if stored is None:
                return "admin", ()
            kind, projects = needed(stored, stored)          # (a skill limited to a project also needs the edit level on that project, as it does for any other change)
            return ("operator", projects) if kind in {"project", "operator"} else ("admin", ())
        if verb in CANDIDATE_VERBS:          # (the skill does not exist yet: a promoted candidate is limited to the task's project, so the rights are edit on that project)
            task_id = params.get("task_id")
            rows = self.db.query("SELECT repository_id FROM tasks WHERE task_id=?", (task_id,)) if isinstance(task_id, str) else []
            return ("project", (str(rows[0][0]),)) if rows else ("admin", ())
        if verb in VARIANT_VERBS:
            stored = skill_module.by_id(self._current().skills).get(target) if isinstance(target, str) else None
            return ("admin", ()) if stored is None else needed(stored, stored)          # (a variant is the skill's own: the rights are the skill's, so a deployment-wide skill's are any operator's (FC-25.2, D-086); adopting needs approve on the task's project as well)
        stored = skill_module.by_id(self._entries(self._current(), which)).get(target) if isinstance(target, str) else None
        if verb == "add":
            return needed(None, {"scope": params.get("scope", "deployment"), "auth_key": params.get("auth_key") if which == "mcp" else None})
        if stored is None:
            return "admin", ()
        if verb == "remove":
            return needed(stored, None)
        if verb == "change" and which == "mcp" and "read_only_tools" in params:
            return "admin", ()          # (FC-20.4b1: marking a tool as only reading is an administrator's statement, at every scope, an empty list included)
        if verb == "change":
            after = dict(stored)
            if "auth_key" in params and which == "mcp":
                after["auth_key"] = params["auth_key"]
            if "scope" in params:
                after["scope"] = params["scope"]
            return needed(stored, after)
        return needed(stored, stored)          # (assign, unassign: the right is the right on the item)

    # ================================================================================================= validation (the request on its own)
    def validate(self, intent_type: str, target: str, params: dict[str, Any]) -> None:
        which, verb = split_intent(intent_type)
        if which == "assessments":
            return self.assessments.validate(verb, target, params)
        noun = self._noun(which)
        if not isinstance(target, str) or not skill_module.ENTRY_ID.fullmatch(target):
            raise AdminInvalid(f"The target of this change is the {noun}'s id: 1 to 48 lowercase letters, digits or hyphens, starting with a letter or digit.")
        allowed = (SKILL_PARAMS if which == "skills" else MCP_PARAMS)[verb]
        self._only(params, set(allowed))
        based_on = params.get("based_on")
        if isinstance(based_on, bool) or not isinstance(based_on, int) or based_on < 0:
            raise AdminInvalid("Say which version of the settings you looked at (based_on). Look at the registry again and try again.")
        if verb in COMMAND_VERBS:
            self._validate_command(verb, params)
            return
        if verb in VARIANT_VERBS:
            self._validate_variant(verb, params)
            return
        if verb in CANDIDATE_VERBS:
            self._validate_candidate(params)
            return
        if verb in STARTER_VERBS:
            self._validate_starter(target, params)
            return
        given = set(params) - {"based_on", "actor"}
        if verb in {"validate", "probe"} and given:
            raise AdminInvalid(f"Checking a {noun} takes no other value. Nothing was changed.")
        if verb in {"validate", "probe"}:
            return
        if which == "mcp" and verb == "change" and "accept_tools" in params:
            if params["accept_tools"] is not True or given != {"accept_tools"}:
                raise AdminInvalid("Accepting the tools of a tool-server connection takes no other value (accept_tools is true on its own). Nothing was changed.")
            return
        if which == "mcp" and verb == "change" and "read_only_tools" in params:
            if given != {"read_only_tools"}:
                raise AdminInvalid("Marking the read-only tools of a tool-server connection takes no other value (read_only_tools on its own, a list of accepted tool names; [] clears the marks). Nothing was changed.")
            try:
                skill_module.checked_read_only_tools(params["read_only_tools"], list(params["read_only_tools"]) if isinstance(params["read_only_tools"], (list, tuple)) else [], "the `read_only_tools` of the request")
            except skill_module.SkillEntryInvalid as exc:
                raise AdminInvalid(str(exc)) from None
            return
        if verb == "add":
            needs = ("name", "provenance") if which == "skills" else ("name", "kind")
            missing = [name for name in needs if params.get(name) in (None, "")]
            if which == "skills":
                uploaded = self._upload_form(params)
                if uploaded is None and params.get("digest") in (None, ""):
                    missing.append("digest")
            if missing:
                raise AdminInvalid(f"Say {', '.join(missing)} for the new {noun}. Nothing was changed.")
        if verb == "change" and not given:
            raise AdminInvalid(f"Say what to change about the {noun}. Nothing was changed.")
        if verb == "remove" and given:
            raise AdminInvalid(f"Removing a {noun} takes no other value. Nothing was changed.")
        if verb in {"assign", "unassign"}:
            self._assignment_fields(verb, params)
            return
        if verb == "change" and "scope" in params and (which != "skills" or params["scope"] != "deployment"):
            raise AdminInvalid("A skill's scope is changed only to deployment (the whole installation), in a change of the skill that enables it or on its own (scope deployment). Nothing was changed.")
        if "override_reason" in params:
            if params.get("status") != "enabled" or given != {"status", "override_reason"}:
                raise AdminInvalid("An override reason is given only when enabling an agent-created skill, with nothing else (status enabled and override_reason). Nothing was changed.")
            problem = candidates_module.override_problem(params["override_reason"])
            if problem is not None:
                raise AdminInvalid(problem)
        if "status" in params and params["status"] not in SET_STATUSES:
            raise AdminInvalid("A status is set only by enabling or disabling the entry (enabled or disabled). `registered` is how an entry starts and `validated` is reserved for the later check. Nothing was changed.")
        try:
            self._trial(which, verb, target, params)
        except (skill_module.SkillEntryInvalid, skill_module.SkillStoreRefused) as exc:
            raise AdminInvalid(str(exc)) from None

    @staticmethod
    def _validate_command(verb: str, params: Mapping[str, Any]) -> None:
        """The request for an approval on its own: the script's path and argument templates (checked by the approval's own rules), a note, or the id of the approval to revoke."""
        if verb == "revoke_command":
            if not isinstance(params.get("approval"), str) or not commands_module.APPROVAL_ID.fullmatch(params["approval"]):
                raise AdminInvalid(f"Say which approval to revoke (approval): its 16-character id, as `{commands_module.LIST_COMMAND}` shows it. Nothing was changed.")
            return
        proof = params.get("step_up")
        if proof is not None and (not isinstance(proof, str) or not _PROOF.fullmatch(proof)):
            raise AdminInvalid("The step-up proof (step_up) is the value the step-up answer gave, unchanged. Confirm again and use the new one. Nothing was changed.")
        asset = params.get("asset")
        if not isinstance(asset, str) or not asset:
            raise AdminInvalid("Say which script to approve (asset): its path inside the skill's package, for example scripts/summarize.py. Nothing was changed.")
        if skill_module.is_fixture_path(asset):
            raise AdminInvalid(f"{asset[:80]!r} is a fixture file. Fixtures are kept in the package for the fixture checks and are never placed in an agent's working copy, so a script under fixtures/ can never be run and cannot be approved. "
                               "Put the script outside fixtures/, for example under scripts/. Nothing was changed.")
        try:
            stand_in = commands_module.build_entry(skill="stand-in", package_digest="0" * 64, asset=asset, asset_digest="0" * 64, arguments=params.get("arguments"), approved_by=STAND_IN_OWNER,
                                                   approved_at="2000-01-01T00:00:00+00:00", note=params.get("note") or "")
        except skill_module.SkillEntryInvalid as exc:
            raise AdminInvalid(str(exc)) from None
        del stand_in

    @staticmethod
    def _validate_variant(verb: str, params: Mapping[str, Any]) -> None:
        """The request for a variant on its own: the kind of agent tool, the approved task and a note (adopting), or the id of the variant to revoke."""
        if verb == "revoke_variant":
            if not isinstance(params.get("variant"), str) or not variants_module.VARIANT_ID.fullmatch(params["variant"]):
                raise AdminInvalid(f"Say which variant to revoke (variant): its 16-character id, as `{variants_module.LIST_COMMAND}` shows it. Nothing was changed.")
            return
        kind, task_id = params.get("kind"), params.get("task_id")
        if not isinstance(kind, str) or not skill_module.ADAPTER_KIND.fullmatch(kind):
            raise AdminInvalid("Say which kind of agent tool the variant is for (kind): lowercase letters, digits, dots, hyphens and underscores. Nothing was changed.")
        if not isinstance(task_id, str) or not skill_module.IDENTIFIER.fullmatch(task_id):
            raise AdminInvalid("Say which approved task wrote the variant (task_id), as `forgecommand task list` shows it. Nothing was changed.")
        if params.get("note") not in (None, ""):
            try:
                skill_module._text(params["note"], "The note", limit=variants_module.MAX_NOTE_CHARS, allow_empty=True)
            except skill_module.SkillEntryInvalid as exc:
                raise AdminInvalid(str(exc)) from None

    @staticmethod
    def _validate_candidate(params: Mapping[str, Any]) -> None:
        """The request to promote a candidate on its own: the approved task that wrote it, an optional name and an optional note."""
        task_id = params.get("task_id")
        if not isinstance(task_id, str) or not skill_module.IDENTIFIER.fullmatch(task_id):
            raise AdminInvalid("Say which approved task wrote the candidate (task_id), as `forgecommand task list` shows it. Nothing was changed.")
        try:
            if params.get("name") not in (None, ""):
                skill_module._text(params["name"], "The name", limit=skill_module.MAX_NAME_CHARS)
            if params.get("note") not in (None, ""):
                skill_module._text(params["note"], "The note", limit=candidates_module.MAX_NOTE_CHARS, allow_empty=True)
        except skill_module.SkillEntryInvalid as exc:
            raise AdminInvalid(str(exc)) from None

    @staticmethod
    def _validate_starter(target: str, params: Mapping[str, Any]) -> None:
        """The request to turn on a starter skill on its own: the starter's id (the target) must be one the catalog ships, and ``target`` (who gets it) is required: ``deployment`` or ``project:REPOSITORY`` (no default)."""
        if params.get("id") not in (None, target):
            raise AdminInvalid("The id in the request and the starter skill it is sent for differ. Name one starter skill. Nothing was changed.")
        try:
            starter_skills.pinned(target)
        except skill_module.SkillStoreRefused as exc:
            raise AdminInvalid(str(exc)) from None
        given = params.get("target")
        if not isinstance(given, str) or not (given == "deployment" or (given.startswith("project:") and assignments_module.TARGET.fullmatch(given))):
            raise AdminInvalid(STARTER_TARGET_WORDS)

    @staticmethod
    def _assignment_fields(verb: str, params: Mapping[str, Any]) -> None:
        if params.get("to") in (None, ""):
            raise AdminInvalid("Say who it is for (to): deployment, project:<repository id>, role:<name>, account:<account id> or agent:<model connection id>. Nothing was changed.")
        try:
            assignments_module.canonical_target(params["to"], "The target (to)")
            if verb == "assign":
                assignments_module.canonical_effect(params.get("effect", "allow"), "The effect")
        except skill_module.SkillEntryInvalid as exc:
            raise AdminInvalid(str(exc)) from None

    # ================================================================================================= PX-1e: skills.add with one uploaded SKILL.md
    def _upload_form(self, params: Mapping[str, Any]) -> bool | None:
        """``True`` when ``skills.add`` names one uploaded file (upload_id and upload_sha256, no digest), ``None`` for the digest form; anything else (both forms, neither, one half) is refused in plain words.
        The upload itself is resolved (the owner's account and session, this purpose, unexpired, hashed again now) by ``service.upload_for``."""
        has_digest = params.get("digest") not in (None, "")
        named = [name for name in UPLOAD_FIELDS if params.get(name) not in (None, "")]
        if "plan_digest" in params and not named:
            raise AdminInvalid("A plan digest belongs to the upload form of this request; with a package digest there is none. Nothing was changed.")
        if has_digest and named:
            raise AdminInvalid(ONE_OR_OTHER_WORDS)
        if not named:
            return None
        if len(named) != len(UPLOAD_FIELDS):
            raise AdminInvalid("An uploaded file is named by both upload_id and upload_sha256 (the answer of the upload). " + FOLDER_WORDS + " Nothing was changed.")
        self.service.upload_for(UPLOAD_PURPOSE, params)          # (refuses with one sentence an upload that is not this person's, this purpose's, unexpired or unchanged)
        return True

    def _uploaded(self, params: Mapping[str, Any]) -> tuple[Any, dict[str, bytes], str]:
        """``(resolved upload, the package files, the digest the package would have)``: the staged bytes read now and re-checked against their SHA-256, the single file made into ``{"SKILL.md": bytes}`` by the
        controller (the page never names a path) and put through the skill store's own package checks.  Computed without storing anything."""
        resolved = self.service.upload_for(UPLOAD_PURPOSE, params)
        raw = self.service.read_upload(resolved)
        try:
            files = skill_module.checked_files({skill_module.REQUIRED_FILE: raw})
            digest = skill_module.manifest_digest(files)
        except skill_module.SkillStoreRefused as exc:
            raise AdminInvalid(str(exc)) from None
        return resolved, files, digest

    def _upload_plan_digest(self, intent_type: str, target: str, resolved: Any, entry: Mapping[str, Any], params: Mapping[str, Any]) -> str:
        """The plan digest (``uploads.envelope_digest``): intent, target, the upload's id, SHA-256 and size, every field the entry is built from (its digest included) and, as base, the digest of the registry facts
        the plan was computed against (settings version, whether the skill exists, the request and the file's size and would-be package digest)."""
        from . import uploads as uploads_module
        base = {"registry": _digest(self.facts(intent_type, target, {name: value for name, value in params.items() if name != "plan_digest"}))}
        return uploads_module.envelope_digest(intent_type, target, resolved.upload_id, resolved.sha256, resolved.size, {key: entry[key] for key in sorted(entry)}, base)

    def _upload_view(self, resolved: Any, files: Mapping[str, bytes], digest: str) -> dict[str, Any]:
        """What the preview shows about the file: its display name, size, SHA-256 and the would-be package digest, with the files and the start of SKILL.md in the package view's own bounded form."""
        from .skill_cli import package_excerpt          # (imported here: the command line brings in more than this module needs)
        name = re.sub(r"[^\x20-\x7e]", "?", str(resolved.name))[:120]
        return {"upload": {"name": name, "size": resolved.size, "sha256": resolved.sha256}, "package": {"digest": digest, **package_excerpt(files)}}

    def _trial(self, which: str, verb: str, target: str, params: Mapping[str, Any]) -> None:
        """Every field given, judged by the registry's own rules (with stand-ins for what the request leaves to the stored entry)."""
        if verb == "remove":
            return
        if which == "skills":
            base = {"id": target, "name": "stand-in", "version": "", "digest": "0" * 64, "adapter_kinds": [], "declared_tools": [], "declared_executables": [], "owner": STAND_IN_OWNER,
                    "scope": "deployment", "provenance": {"kind": "imported-file", "ref": "stand-in"}, "status": "registered"}
            for name in ("name", "version", "digest", "adapter_kinds", "declared_tools", "declared_executables", "scope", "provenance", "status"):
                if name in params:
                    base[name] = params[name]
            skill_module.canonical_skill(base)
            return
        if verb == "add":
            kind = params.get("kind")
            base = {"id": target, "name": params.get("name"), "owner": STAND_IN_OWNER, "scope": params.get("scope", "deployment"), "kind": kind,
                    "command": params.get("command"), "url": params.get("url"), "auth_key": params.get("auth_key"), "declared_tools": [], "health": None, "status": "registered"}
            skill_module.canonical_connection(base)
            return
        base = {"id": target, "name": params.get("name", "stand-in"), "owner": STAND_IN_OWNER, "scope": "deployment", "kind": "external-http", "command": None,
                "url": "https://tools.example.test/mcp", "auth_key": params.get("auth_key"), "declared_tools": [], "health": None, "status": params.get("status", "registered")}
        skill_module.canonical_connection(base)
        if params.get("url") not in (None, ""):
            skill_module.checked_url(params["url"], "The `url` of the connection")
        if params.get("command") not in (None, [], ()):
            skill_module.checked_command(params["command"], "the `command` of the connection")

    # ================================================================================================= facts
    def facts(self, intent_type: str, target: str, params: dict[str, Any]) -> dict[str, Any]:
        which, verb = split_intent(intent_type)
        if which == "assessments":
            return self.assessments.facts(verb, target, params)
        record = self._current()
        found = skill_module.by_id(self._entries(record, which)).get(target)
        facts = {"entry": target, "settings_version": record.version, "readable": record.readable, "exists": found is not None,
                 "now": None if found is None else skill_module.audit_summary([found]), "request": request_digest(params)}
        if which == "skills" and verb == "add":
            try:
                uploaded = self._upload_form(params)
                if uploaded:
                    resolved, _files, would_be = self._uploaded(params)
                    facts["upload"] = {"upload_sha256": resolved.sha256, "size": resolved.size, "package_digest": would_be}          # (so a file or a package that changes between the plan and the confirmation makes the plan stale)
            except AdminInvalid as exc:
                from .intents import IntentInvalid          # (a facts reader answers in the pipeline's words)
                raise IntentInvalid(str(exc)) from None
        if verb == "approve_command" and found is not None:
            facts["script"] = self._script_facts(found, params)          # (so a package or script that changes between the plan and the confirmation makes the plan stale)
        if verb == "revoke_command":
            approval = commands_module.by_id(record.command_approvals).get(str(params.get("approval")))
            facts["approval"] = None if approval is None else _digest(approval)
        if verb == "adopt_variant" and found is not None:
            facts["variant"] = self._adoption_facts(target, params)          # (so a task, an approval, a candidate, a package or an adapter that changes between the plan and the confirmation makes the plan stale)
        if verb == "revoke_variant":
            variant = variants_module.by_id(record.variants).get(str(params.get("variant")))
            facts["variant_entry"] = None if variant is None else _digest(variant)
        if verb in STARTER_VERBS:
            facts["starter"] = self._starter_facts(target)          # (so a catalog row or installed files that change between the plan and the confirmation make the plan stale)
        if verb == "adopt_candidate":
            facts["candidate"] = self._promotion_facts(target, params)          # (so a task, an approval, a candidate commit or a registration that changes between the plan and the confirmation makes the plan stale)
        if verb == "change" and which == "skills" and params.get("status") == "enabled" and candidates_module.is_agent_created(found):
            facts["evidence"] = self._passing_evidence(found, params)          # (so fixture evidence that appears or goes between the plan and the confirmation makes the plan stale)
        if which == "mcp" and params.get("accept_tools") is True and found is not None and found.get("kind") in ("external-http", "managed-stdio"):
            latest = self._results().latest_ok(target, _probe().target_digest(found))      # (so a newer probe, or an address or command change, makes the plan stale)
            facts["probe"] = None if latest is None else {"sequence_id": latest["sequence_id"], "tools_digest": latest["tools_digest"]}
        return facts

    def _script_facts(self, skill: Mapping[str, Any], params: Mapping[str, Any]) -> Any:
        """The package and script digests an approval would bind, as the skill store holds them now (``None`` when they cannot be read)."""
        try:
            files = self._skill_store().read_package(str(skill["digest"]))
        except (skill_module.SkillStoreRefused, OSError, ValueError):
            return None
        data = files.get(str(params.get("asset")))
        return {"package_digest": skill["digest"], "asset_digest": None if data is None else hashlib.sha256(data).hexdigest()}

    def _adoption_facts(self, target: str, params: Mapping[str, Any]) -> Any:
        """What an adoption binds (``Adoptable.facts``), or the plain reason it cannot be made (a refusal is bound too, so the plan goes stale as soon as the answer changes)."""
        from . import skill_variant_adoption as adoption
        try:
            return adoption.inspect(self.db, self._current(), self._skill_store(), target, str(params.get("kind")), str(params.get("task_id"))).facts()
        except (adoption.VariantRefused, AdminInvalid) as exc:
            return {"refused": str(exc)[:300]}

    @staticmethod
    def _starter_facts(target: str) -> Any:
        """What turning a starter on binds: ``(id, version, manifest digest)`` of the package read from the installed files now, or the plain reason it cannot be used (a refusal is bound too)."""
        try:
            row = starter_skills.pinned(target)
            return {"id": target, "version": row[2], "manifest_digest": skill_module.manifest_digest(starter_skills.load(target))}
        except skill_module.SkillStoreRefused as exc:
            return {"refused": str(exc)[:300]}

    def _promotion_facts(self, target: str, params: Mapping[str, Any]) -> Any:
        """What a promotion binds (``Promotable.facts``), or the plain reason it cannot be made (a refusal is bound too, so the plan goes stale as soon as the answer changes)."""
        from . import skill_candidate_adoption as promotion
        try:
            return promotion.inspect(self.db, self._current(), target, str(params.get("task_id"))).facts()
        except promotion.VariantRefused as exc:
            return {"refused": str(exc)[:300]}

    def _passing_evidence(self, entry: Mapping[str, Any], params: Mapping[str, Any]) -> bool:
        """Whether a current passing fixture run exists for the package the entry would have (the newest run for each kind of agent tool, as ``skill fixtures`` shows it; the run is for the package and the
        subject the skill is given now; its evidence file still verifies).  Fails closed: anything that cannot be read is no evidence."""
        context = self._lint_context()
        if context is None:
            return False
        candidate = dict(entry)
        if "digest" in params:
            candidate["digest"] = params["digest"]
        from . import skill_fixtures
        try:
            shown = skill_fixtures.view(self.db, context[0], candidate, context[1])
        except ConductorError:
            return False
        return bool(shown.get("ok")) and any(row.get("result") == "PASS" and row.get("current") and row.get("evidence_verifies") for item in shown.get("fixtures", []) for row in item.get("latest", []))

    @staticmethod
    def _gate_applied(which: str, verb: str) -> bool:
        """The marker the settings store accepts for moving an agent-created skill to enabled: only the ``skills.change`` path sets it, because ``_enable_gate`` has already judged it there."""
        return which == "skills" and verb == "change"

    def _is_administrator(self, principal: Any) -> bool:
        """Whether this principal is an administrator now (an administrator account with its admin session, or the workstation itself): the rule ``_registry_refusal`` applies to a deployment-wide item."""
        return bool(principal is not None and principal.is_human and principal.auth_method != "emergency" and self.service.admin_refusal(principal, need_session=True) is None)

    def _enable_gate(self, current: Mapping[str, Any], entry: Mapping[str, Any], params: Mapping[str, Any], principal: Any) -> None:
        """FC-25: enabling an agent-created skill needs a current passing fixture run, or an administrator's recorded override.  Anything else is not judged here (an imported skill is unchanged by this rule)."""
        if params.get("status") != "enabled" or current.get("status") == "enabled" or not candidates_module.is_agent_created(current):
            if "override_reason" in params and not candidates_module.is_agent_created(current):
                raise AdminInvalid(f"The override is only for an agent-created skill, and {current.get('id')!r} was not created by an agent, so it needs no fixture evidence. Enable it without an override reason. Nothing was changed.")
            return
        override = params.get("override_reason")
        if override is not None and not self._is_administrator(principal) and principal is not None and self.service.viewer(principal).admin:
            raise AdminInvalid("The override is an administrator's, and an administrator uses it through the admin session. " + (self.service.admin_refusal(principal, need_session=True) or "Nothing was changed."))
        message = candidates_module.enable_gate(entry, passing=False if override is not None else self._passing_evidence(entry, params), override_reason=override,
                                                administrator=self._is_administrator(principal))
        if message is not None:
            raise AdminInvalid(message)

    def _skill_store(self) -> skill_module.SkillStore:
        provider = self.service.skill_store
        store = provider() if provider is not None else None
        if store is None:
            raise AdminInvalid("The skill store is not available to this command, so no script can be checked. Nothing was changed.")
        return store

    # ================================================================================================= the change
    def _command_update(self, verb: str, target: str, params: Mapping[str, Any], principal: Any, record: Any) -> tuple[dict[str, Any], dict[str, Any]]:
        """``(settings update, the approval this request adds or removes)`` for ``skills.approve_command`` and ``skills.revoke_command``, with every refusal in plain words."""
        skill = skill_module.by_id(record.skills).get(target)
        if skill is None:
            raise AdminInvalid(f"There is no skill called {target!r}. The list may be out of date: look at it again (forgecommand skill list). Nothing was changed.")
        approvals = record.command_approvals
        if verb == "revoke_command":
            found = next((item for item in approvals if item["id"] == params["approval"] and item["skill"] == target), None)
            if found is None:
                raise AdminInvalid(f"There is no approval {str(params['approval'])[:16]!r} for the skill {target!r}. See them with: {commands_module.LIST_COMMAND} {target}. Nothing was changed.")
            return {COMMAND_APPROVALS: [item for item in approvals if item["id"] != found["id"]]}, found
        try:
            files = self._skill_store().read_package(str(skill["digest"]))
        except skill_module.SkillStoreRefused as exc:
            raise AdminInvalid(f"The skill's stored package could not be read ({str(exc)[:200]}), so no script of it can be approved. Nothing was changed.") from None
        asset = str(params["asset"])
        data = files.get(asset)
        if data is None:
            raise AdminInvalid(f"The skill {target!r} has no file {asset[:80]!r} in its package, so there is nothing to approve. See its files with: forgecommand skill inspect {target}. Nothing was changed.")
        problem = commands_module.script_problem(data, asset)
        if problem is not None:
            raise AdminInvalid(f"The file {asset[:80]!r} cannot be approved as a script: {problem}. Only UTF-8 Python source is approved (it is checked, never run). Nothing was changed.")
        if any(item["skill"] == target and item["asset"] == asset and item["package_digest"] == skill["digest"] for item in approvals):
            existing = next(item for item in approvals if item["skill"] == target and item["asset"] == asset and item["package_digest"] == skill["digest"])
            raise AdminInvalid(f"The script {asset[:80]!r} of the skill {target!r} is already approved for this package (approval {existing['id']}). To change what it may be given, revoke it first "
                               f"({commands_module.REVOKE_COMMAND} {target} {existing['id']}) and approve it again. Nothing was changed.")
        now = self.service._clock().astimezone(UTC).isoformat(timespec="seconds")
        entry = commands_module.build_entry(skill=target, package_digest=str(skill["digest"]), asset=asset, asset_digest=hashlib.sha256(data).hexdigest(), arguments=params["arguments"],
                                            approved_by=self._person(principal), approved_at=now, note=str(params.get("note") or ""))
        return {COMMAND_APPROVALS: [*approvals, entry]}, entry

    def _variant_update(self, verb: str, target: str, params: Mapping[str, Any], principal: Any, record: Any) -> tuple[dict[str, Any], dict[str, Any]]:
        """``(settings update, the variant this request adds or removes)`` for ``skills.adopt_variant`` and ``skills.revoke_variant``, with every refusal in plain words.  Adopting judges the whole chain
        (``skill_variant_adoption.inspect``) from the controller's records and Git; the files are stored only by ``execute``."""
        from . import skill_variant_adoption as adoption
        skill = skill_module.by_id(record.skills).get(target)
        if skill is None:
            raise AdminInvalid(f"There is no skill called {target!r}. The list may be out of date: look at it again (forgecommand skill list). Nothing was changed.")
        if verb == "adopt_variant" and (skill.get("provenance") or {}).get("kind") == skill_module.SHIPPED_KIND:
            raise AdminInvalid(f"The skill {target!r} is a starter skill the product ships, so no variant of it can be adopted: what agents are given for it is always ForgeCommand's own text. "
                               "Register your own skill if you want a changed version. Nothing was changed.")
        variants = record.variants
        if verb == "revoke_variant":
            found = next((item for item in variants if item["id"] == params["variant"] and item["skill"] == target), None)
            if found is None:
                raise AdminInvalid(f"There is no variant {str(params['variant'])[:16]!r} of the skill {target!r}. See them with: {variants_module.LIST_COMMAND} {target}. Nothing was changed.")
            self._adoption.value = None
            return {VARIANTS: [item for item in variants if item["id"] != found["id"]]}, found
        try:
            adoptable = adoption.inspect(self.db, record, self._skill_store(), target, str(params["kind"]), str(params["task_id"]))
        except adoption.VariantRefused as exc:
            raise AdminInvalid(str(exc)) from None
        now = self.service._clock().astimezone(UTC).isoformat(timespec="seconds")
        entry = variants_module.build_entry(skill=target, source_digest=adoptable.source_digest, adapter_kind=adoptable.kind, adapter_id=adoptable.adapter_id, adapter_version=adoptable.adapter_version,
                                            variant_digest=adoptable.variant_digest, request_id=adoptable.request_id, task_id=adoptable.task_id, candidate_sha=adoptable.candidate_sha,
                                            adopted_by=self._person(principal), adopted_at=now, note=str(params.get("note") or ""))
        self._adoption.value = adoptable
        return {VARIANTS: [*variants, entry]}, entry

    def _variant_lines(self, verb: str, target: str, entry: Mapping[str, Any], record: Any) -> list[str]:
        """What the person who confirms is shown about a variant: the source and variant digests, the Markdown files it changes (with line counts, never contents), the adapter, the task and who approved
        it, the fixture evidence there is for the source, and that a variant grants nothing."""
        if verb == "revoke_variant":
            return ["The revocation applies to the next step that is prepared; a step that already has the variant keeps what it was given.",
                    "The package stays in the store and nothing about the skill, its assignments or its approvals changes: steps for that kind are given the format adapter's output again."]
        adoptable = getattr(self._adoption, "value", None)
        changes = [] if adoptable is None else adoptable.changes
        lines = [f"Skill: {target}", f"Source package: {str(entry['source_digest'])[:12]}", f"Variant package: {str(entry['variant_digest'])[:12]}",
                 f"Agent tool kind: {entry['adapter_kind']} (format adapter {entry['adapter_id']}@{entry['adapter_version']})",
                 f"Task: {entry['task_id']} (request {entry['request_id']}), approved by {adoptable.approver if adoptable is not None else '?'}; candidate commit {str(entry['candidate_sha'])[:12]}"]
        if changes:
            lines.append(f"Markdown files the variant changes ({len(changes)}; line counts only, no contents):")
            lines += [f"  {item['path']}: {item['change']}, +{item['lines_added']} -{item['lines_removed']}" for item in changes]
        else:
            lines.append("The variant changes no Markdown file: it is the same as the source.")
        lines.append(self._fixture_words(target, record))
        lines.append(variants_module.NEEDS_FIXTURES)
        lines.append(variants_module.GRANTS_NOTHING)
        return lines

    def _candidate_update(self, target: str, params: Mapping[str, Any], principal: Any, record: Any) -> tuple[dict[str, Any], dict[str, Any]]:
        """``(settings update, the entry this request registers)`` for ``skills.adopt_candidate``, with every refusal in plain words.  Judges the whole chain (``skill_candidate_adoption.inspect``) from the
        controller's records and Git; the files are stored only by ``execute``."""
        from . import skill_candidate_adoption as promotion
        try:
            promotable = promotion.inspect(self.db, record, target, str(params["task_id"]))
        except promotion.VariantRefused as exc:
            raise AdminInvalid(str(exc)) from None
        name = str(params.get("name") or "").strip() or promotable.name
        try:
            entry = candidates_module.build_entry(skill_id=target, name=name, digest=promotable.package_digest, owner=self._person(principal),
                                                  project=promotable.repository_id, request_id=promotable.request_id)
        except skill_module.SkillEntryInvalid as exc:
            raise AdminInvalid(str(exc)) from None
        self._project_scope_check(entry["scope"])
        self._adoption.value = promotable
        return {SKILLS_REGISTRY: [*record.skills, entry]}, entry

    def _starter_update(self, target: str, params: Mapping[str, Any], principal: Any, record: Any) -> tuple[dict[str, Any], dict[str, Any]]:
        """``(settings update, the entry this request registers)`` for ``skills.add_starter``, with every refusal in plain words.  The package is read from the controller's own installed files and compared with the
        catalog's pin (``starter_skills.load``), checked for every kind of agent tool a step can run with, and only then described as one entry (status enabled, owned by the actor, scope deployment, provenance
        ``shipped``) and one allow assignment to the chosen target.  Both go in one settings write; the package is stored only by ``execute``.  Nothing is judged from a file a person supplied."""
        if not self._is_administrator(principal):
            raise AdminInvalid("Turning on a starter skill gives it to agent tasks, so only an administrator can do it. Ask an administrator, or turn it on at the workstation command line. Nothing was changed.")
        known = skill_module.by_id(record.skills)
        if target in known:
            if _is_starter_entry(known[target], target):
                raise AdminInvalid(f"The starter skill {target} is already turned on (it is in the Skills list). Enable or assign it there, or remove it first to turn it on again. Nothing was changed.")
            raise AdminInvalid(STARTER_CLASH_WORDS + " Nothing was changed.")
        try:
            row = starter_skills.pinned(target)
            files = starter_skills.load(target)
            digest = skill_module.manifest_digest(files)
            self._starter_checks(target, files)
            entry = skill_module.canonical_skill({"id": target, "name": row[1], "version": row[2], "digest": digest, "format": skill_module.FORMATS[0], "adapter_kinds": [], "declared_tools": [],
                                                   "declared_executables": [], "owner": self._person(principal), "scope": "deployment",
                                                   "provenance": {"kind": skill_module.SHIPPED_KIND, "ref": starter_skills.ref(target, row[2])}, "status": "enabled"})
            to = assignments_module.canonical_target(params.get("target"), "The target")
        except (skill_module.SkillEntryInvalid, skill_module.SkillStoreRefused) as exc:
            raise AdminInvalid(str(exc)) from None
        self._project_scope_check(to)
        subject = assignments_module.subject_of("skills", target)
        rest = [item for item in record.skill_assignments if (item["subject"], item["target"]) != (subject, to)]
        self._adoption.value = SimpleNamespace(package_digest=digest, files=files)          # (the preview checks the entry's package against these files; execute stores them)
        return {SKILLS_REGISTRY: [*record.skills, entry], SKILL_ASSIGNMENTS: [*rest, {"subject": subject, "target": to, "effect": "allow"}]}, entry

    @staticmethod
    def _starter_checks(target: str, files: Mapping[str, bytes]) -> None:
        """The package check (``skills.validate``'s rules, pure: nothing is kept) for every kind of agent tool a step can run with; any failure refuses the turn-on (FC-45 S1)."""
        for kind in _lint().reachable_kinds({}):
            try:
                prepared = _adapters().prepare(files, kind)
            except (_adapters().NoAdapter, _adapters().AdapterRefused) as exc:
                raise AdminInvalid(f"The starter skill {target} could not be prepared for the agent tool {kind} ({str(exc)[:200]}), so it was not turned on. Nothing was changed.") from None
            result = _lint().lint_package(prepared.files, declared_tools=[], declared_executables=[], adapter_kind=kind)
            if not result.passed:
                raise AdminInvalid(f"The starter skill {target} did not pass its checks for the agent tool {kind}: {_lint().failure_words({'findings': list(result.findings)}, 200)} "
                                   "It was not turned on. Nothing was changed.")

    @staticmethod
    def _starter_lines(target: str, entry: Mapping[str, Any], to: str) -> list[str]:
        """What the administrator who confirms is shown: what is stored, who gets it, that nothing else changes and how to turn it off."""
        who = ("every agent task in this installation" if to == "deployment" else f"agent tasks in the project {to[len('project:'):]} only")
        return [f"Stored: the starter skill {entry['name']} (version {entry['version']}, package {str(entry['digest'])[:12]}), copied from the files ForgeCommand shipped, and registered as enabled, owned by {entry['owner']}.",
                f"Who gets it: {who} (an allow for {assignments_module.describe_target(to)}).",
                "Permissions, the sandbox and tool policy do not change: a starter skill is written guidance only and declares no program or tool.",
                f"To turn it off: forgecommand skill disable {target}; to take it back from {'everyone' if to == 'deployment' else 'the project'}: forgecommand skill unassign {target} --to {to}."]

    def _candidate_lines(self, target: str, entry: Mapping[str, Any]) -> list[str]:
        """What the person who confirms is shown about a candidate: the files (paths and line counts, never contents), the name and description from its front matter, the fixtures, the scope and owner, the
        task and who approved it, and that promoting grants nothing."""
        promotable = getattr(self._adoption, "value", None)
        named = "" if promotable is None or promotable.name == entry["name"] else f" (the front matter says {_bounded(promotable.name)})"
        lines = [f"Skill: {target}", f"Name: {entry['name']}{named}", f"Description (from the front matter): {_bounded(promotable.description) if promotable is not None else '?'}",
                 f"Package: {str(entry['digest'])[:12]}", f"Scope: {entry['scope']}; owner: {entry['owner']}; status: {entry['status']}"]
        if promotable is not None:
            lines.append(f"Task: {promotable.task_id} (request {entry['provenance']['ref']}), approved by {promotable.approver}; candidate commit {promotable.candidate_sha[:12]}")
            lines.append(f"Files ({len(promotable.rows)}; paths and line counts only, no contents):")
            lines += [f"  {row['path']}: {row['lines']} line{'s' if row['lines'] != 1 else ''}" for row in promotable.rows]
            lines.append(f"Fixtures: {', '.join(promotable.fixtures)}" if promotable.fixtures else "Fixtures: none (it needs fixture evidence, or an administrator's recorded override, before it can be enabled)")
        lines.append(candidates_module.GRANTS_NOTHING)
        return lines

    @staticmethod
    def _adapter_now(kind: str) -> tuple[str, int] | None:
        """``(id, version)`` of the format adapter registered for a kind now, or ``None`` when there is none."""
        adapters = _adapters()
        try:
            adapter = adapters.for_kind(kind)
        except adapters.NoAdapter:
            return None
        return adapter.id, adapter.version

    def _fixture_words(self, target: str, record: Any) -> str:
        """The existing fixture evidence for the source skill, in one line (reading only)."""
        entry = skill_module.by_id(record.skills).get(target)
        context = self._lint_context()
        if entry is None or context is None:
            return "Fixture evidence for the source: not available here."
        from . import skill_fixtures
        try:
            summary = skill_fixtures.summary(self.db, context[0], entry, context[1])
        except ConductorError:
            return "Fixture evidence for the source: could not be read."
        if not summary.get("ok") or not summary.get("fixtures"):
            return "Fixture evidence for the source: the skill carries no fixtures."
        passing = sum(1 for row in summary.get("latest", []) if row.get("result") == "PASS" and row.get("current"))
        return (f"Fixture evidence for the source: {summary['fixtures']} fixture{'s' if summary['fixtures'] != 1 else ''}, {passing} current passing result{'s' if passing != 1 else ''} "
                f"(see forgecommand skill fixtures {target}).")

    @staticmethod
    def _override_words(params: Mapping[str, Any]) -> str:
        return (f"Administrator override: the skill is enabled without a current passing fixture run, and the reason is recorded in the audit trail and the settings history: "
                f"{_bounded(str(params['override_reason']).strip())}")

    def _command_lines(self, verb: str, target: str, entry: Mapping[str, Any]) -> list[str]:
        """What the person who confirms is shown about an approval: what it binds, every argument template written out, and what it lets an agent do."""
        if verb == "revoke_command":
            return ["The revocation applies to the next command request, including in attempts that are already running; a command that is already running is not interrupted (cancel the step to stop it).",
                    "The package and its files are not changed."]
        size = ""
        try:
            data = self._skill_store().read_package(str(entry["package_digest"])).get(str(entry["asset"]))
            size = f"{len(data):,} bytes, " if data is not None else ""
        except (skill_module.SkillStoreRefused, AdminInvalid, OSError):
            pass
        lines = [f"Skill: {target}", f"Package: {str(entry['package_digest'])[:12]}", f"Script: {entry['asset']} ({size}digest {str(entry['asset_digest'])[:12]})", f"Interpreter: {entry['interpreter']}",
                 f"Arguments an agent may give it ({len(entry['arguments'])} shape{'s' if len(entry['arguments']) != 1 else ''}; {commands_module.PATH_PLACEHOLDER} stands for one relative path inside the working copy):"]
        lines += [f"  {commands_module.describe_template(template)}" for template in entry["arguments"]]
        lines.append(commands_module.ENDS_WITH)
        return lines

    def _update(self, which: str, verb: str, target: str, params: Mapping[str, Any], principal: Any) -> tuple[dict[str, Any], Any, dict[str, Any] | None]:
        """``(updates, record, entry)``: the settings update this request would make from the current settings, and the entry it leaves (the item for an assignment; ``None`` for a removal)."""
        noun = self._noun(which)
        setting = SKILLS_REGISTRY if which == "skills" else MCP_CONNECTIONS
        record = self._registry_settings().current()
        if not record.readable:
            raise AdminInvalid("The stored settings could not be read, so the registry cannot be changed until an administrator fixes them (forgecommand settings show).")
        if verb in COMMAND_VERBS:
            updates, approval = self._command_update(verb, target, params, principal, record)
            return updates, record, approval
        if verb in VARIANT_VERBS:
            updates, variant = self._variant_update(verb, target, params, principal, record)
            return updates, record, variant
        if verb in CANDIDATE_VERBS:
            updates, promoted = self._candidate_update(target, params, principal, record)
            return updates, record, promoted
        if verb in STARTER_VERBS:
            updates, started = self._starter_update(target, params, principal, record)
            return updates, record, started
        items = self._entries(record, which)
        known = skill_module.by_id(items)
        try:
            if verb == "add":
                if target in known:
                    raise AdminInvalid(f"There is already a {noun} called {target!r}. Change it instead. Nothing was changed.")
                entry = self._new_entry(which, target, params, principal)
                self._project_scope_check(entry["scope"])
                self.key_problem(which, None, entry, principal)
                return {setting: [*items, entry]}, record, entry
            current = known.get(target)
            if current is None:
                raise AdminInvalid(f"There is no {noun} called {target!r}. The list may be out of date: look at it again. Nothing was changed.")
            if verb in {"assign", "unassign"}:
                return self._assignment_update(which, verb, target, params, record), record, current
            if verb == "remove":
                return {setting: [item for item in items if item["id"] != target]}, record, None
            entry = self._changed_entry(which, current, params)
            self.key_problem(which, current, entry, principal)
            if which == "skills":
                self._enable_gate(current, entry, params, principal)
            return {setting: [entry if item["id"] == target else item for item in items]}, record, entry
        except (skill_module.SkillEntryInvalid, skill_module.SkillStoreRefused) as exc:
            raise AdminInvalid(str(exc)) from None

    @staticmethod
    def _assignment_update(which: str, verb: str, target: str, params: Mapping[str, Any], record: Any) -> dict[str, Any]:
        subject = assignments_module.subject_of(which, target)
        to = assignments_module.canonical_target(params["to"], "The target (to)")
        entries = record.skill_assignments
        rest = [item for item in entries if (item["subject"], item["target"]) != (subject, to)]
        if verb == "unassign":
            if len(rest) == len(entries):
                raise AdminInvalid(f"{assignments_module.describe_subject(subject).capitalize()} is not assigned to {assignments_module.describe_target(to)}, so there is nothing to take away. "
                                   f"See what is assigned: forgecommand {'skill' if which == 'skills' else 'mcp'} inspect {target}. Nothing was changed.")
            return {SKILL_ASSIGNMENTS: rest}
        return {SKILL_ASSIGNMENTS: [*rest, {"subject": subject, "target": to, "effect": assignments_module.canonical_effect(params.get("effect", "allow"))}]}

    def _new_entry(self, which: str, target: str, params: Mapping[str, Any], principal: Any) -> dict[str, Any]:
        owner = self._person(principal)
        if which == "skills":
            return skill_module.canonical_skill({
                "id": target, "name": params.get("name"), "version": params.get("version", ""), "digest": params.get("digest"), "format": skill_module.FORMATS[0],
                "adapter_kinds": params.get("adapter_kinds", []), "declared_tools": params.get("declared_tools", []), "declared_executables": params.get("declared_executables", []),
                "owner": owner, "scope": params.get("scope", "deployment"), "provenance": params.get("provenance"), "status": "registered"})
        return skill_module.canonical_connection({
            "id": target, "name": params.get("name"), "owner": owner, "scope": params.get("scope", "deployment"), "kind": params.get("kind"), "command": params.get("command"),
            "url": params.get("url"), "auth_key": params.get("auth_key"), "declared_tools": [], "health": None, "status": "registered"})

    def _results(self) -> Any:
        return _probe().ProbeResults(self.db, clock=self.service._clock)

    @staticmethod
    def _dropped_marks(record: Any, target: str, entry: Mapping[str, Any]) -> list[str]:
        """A warning, by name, for each read-only mark an acceptance of the tools drops because the server no longer lists that tool."""
        before = skill_module.by_id(record.mcp_connections).get(target) or {}
        dropped = [name for name in before.get("read_only_tools") or [] if name not in (entry.get("read_only_tools") or [])]
        if not dropped:
            return []
        shown = ", ".join(f"`{name}`" for name in dropped[:5]) + (f" and {len(dropped) - 5} more" if len(dropped) > 5 else "")
        return [f"The read-only mark of {shown} is dropped, because the server no longer lists {'it' if len(dropped) == 1 else 'them'}. An administrator can mark a tool again once it is accepted."]

    def _accepted_tools(self, current: Mapping[str, Any]) -> list[str]:
        """The tools of the latest successful probe of this connection's current address, as plain names (or why there are none to accept)."""
        name = str(current["id"])
        started = current.get("kind") == "managed-stdio"
        if (started and not current.get("command")) or (not started and current.get("kind") != "external-http"):
            raise AdminInvalid(f"{_probe().NOT_CHECKED_STDIO[0].upper() + _probe().NOT_CHECKED_STDIO[1:]}, so there are no tools to accept. Nothing was changed.")
        latest = self._results().latest_ok(name, _probe().target_digest(current))
        if latest is None:
            raise AdminInvalid(f"No successful check of the {'command' if started else 'address'} of {name!r} is kept, so there are no tools to accept. Check it first: forgecommand mcp probe {name} --plan. Nothing was changed.")
        if latest["tool_count"] != len(latest["tool_names"]):
            raise AdminInvalid(f"The latest check of {name!r} listed {latest['tool_count']} tools but only {len(latest['tool_names'])} had plain names the controller keeps, so accepting them would declare an "
                               "incomplete list. Ask the server's owner to use plain tool names, then check it again. Nothing was changed.")
        return list(latest["tool_names"])

    def _changed_entry(self, which: str, current: Mapping[str, Any], params: Mapping[str, Any]) -> dict[str, Any]:
        changed = dict(current)
        fields = ("name", "version", "digest", "adapter_kinds", "declared_tools", "declared_executables", "status", "scope") if which == "skills" else ("name", "url", "command", "auth_key", "status")
        for name in fields:
            if name in params:
                changed[name] = params[name]
        if which == "mcp":
            if "read_only_tools" in params:
                if not current.get("declared_tools"):
                    raise AdminInvalid(f"The connection {current['id']!r} has no accepted tools, so there is nothing to mark. Check it and accept its tools first: forgecommand mcp probe {current['id']} --plan, "
                                       f"then forgecommand mcp accept-tools {current['id']} --plan. Nothing was changed.")
                changed["read_only_tools"] = params["read_only_tools"]          # (replaces the marks; ``canonical_connection`` holds them to the accepted tools)
            elif params.get("accept_tools") is True:
                changed["declared_tools"] = self._accepted_tools(current)
                changed["read_only_tools"] = [name for name in current.get("read_only_tools") or [] if name in changed["declared_tools"]]          # (keeps a mark only on a tool still accepted; never adds one)
            elif ("url" in params and str(params["url"]).strip() != str(current.get("url"))) or ("command" in params and params["command"] != current.get("command")):
                changed["declared_tools"] = []          # (tools declared for one address or program are not declared for another, and neither are the marks)
                changed["read_only_tools"] = []
        if which == "skills" and candidates_module.is_agent_created(current):
            self._agent_created_change(current, changed, params)
        if which == "skills":
            if changed["digest"] != current["digest"] and current["status"] in ("enabled", "validated"):
                raise AdminInvalid(f"The skill {current['id']!r} is {current['status']}, so its package is not replaced under that decision. Disable it first (forgecommand skill disable {current['id']}), "
                                   "replace the package, then enable it again. Nothing was changed.")
            return skill_module.canonical_skill(changed)
        return skill_module.canonical_connection(changed)

    def _agent_created_change(self, current: Mapping[str, Any], changed: Mapping[str, Any], params: Mapping[str, Any]) -> None:
        """FC-25 (D-075): an agent-created skill declares no programs, tools or agent tool kinds, and its package is replaced only by one that passes the candidate rule.  The settings store enforces the same
        for every write path; this says it in plain words first."""
        for field in ("declared_tools", "declared_executables", "adapter_kinds"):
            if field in params and params[field]:
                raise AdminInvalid(f"The skill {current['id']!r} was created by an agent, so it declares no programs or tools and no agent tool kinds (`{field}` must stay empty): an instruction package is guidance only. "
                                   "Nothing was changed.")
        if changed["digest"] != current["digest"]:
            try:
                candidates_module.candidate_facts(skill_module.checked_files(self._skill_store().read_package(str(changed["digest"]))))
            except (skill_module.SkillStoreRefused, skill_module.SkillEntryInvalid) as exc:
                raise AdminInvalid(f"The skill {current['id']!r} was created by an agent, so its package can be replaced only by one that passes the candidate rule (Markdown files only outside fixtures/, front matter "
                                   f"with a name and a description, fixtures that parse): {str(exc)[:240]} Nothing was changed.") from None

    def key_problem(self, which: str, current: Mapping[str, Any] | None, entry: Mapping[str, Any], principal: Any) -> None:
        """FC-25.2 (D-086): a tool-server connection that names a stored key (new, or with its key or address changed) must name a key that already exists and may be sent to the host of the connection's
        address, whoever sets it up.  Judged here, before anything is stored, with words that name the key and the host and never a value.  The key store stays the authority at use (``KeyStore.resolve``).
        A managed program with a key is set up only at the workstation (it needs its program, which only the workstation sets)."""
        name = entry.get("auth_key") if which == "mcp" else None
        if not name or principal is None or getattr(principal, "auth_method", None) in {"local", "socket"}:
            return          # (the workstation's command line keeps its own checks: the settings store judges that the key exists, and the key store judges the host when the key is used)
        if current is not None and all(current.get(field) == entry.get(field) for field in ("auth_key", "url", "kind")):
            return          # (left as it was: not judged again, so a key moved to other hosts later never makes an old connection unchangeable)
        label = entry.get("id")
        if entry.get("kind") != "external-http":
            raise AdminInvalid(f"The connection {label!r} runs a program on this machine, and a stored key given to a program is set up only at the workstation (forgecommand mcp add or edit with --key). "
                               "Nothing was changed.")
        host = str(urlsplit(str(entry.get("url"))).hostname or "").lower()
        try:
            hosts = key_rules.hosts_in(self.db, str(name))
        except Exception:  # noqa: BLE001 - the key store cannot be read: fail closed
            raise AdminInvalid(f"The stored key `{name}` could not be looked up, so the connection {label!r} was not set up. Try again, or ask an administrator to check the keys (forgecommand secrets list). Nothing was changed.") from None
        if hosts is None:
            raise AdminInvalid(f"The stored key `{name}` does not exist, so the connection {label!r} was not set up. Only an administrator stores keys: ask one to add it (forgecommand secrets add {name} --source encrypted "
                               f"--host {host or 'the-tool-server-host'}), or choose a key that is already stored. Nothing was changed.")
        if host not in hosts:
            raise AdminInvalid(f"The connection {label!r} is at {host or 'an address with no host'}, but the stored key `{name}` may be sent only to {', '.join(hosts)}. A key is bound to the hosts it was stored for, "
                               f"so it was not used and nothing was changed. Choose a key that allows {host or 'this host'}, or ask an administrator to store the key again for it "
                               f"(forgecommand secrets rotate {name} --host {host or 'the-tool-server-host'}).")

    def _project_scope_check(self, scope: str) -> None:
        if not scope.startswith("project:"):
            return
        repository = scope[len("project:"):]
        if repository not in set(self.service._project_ids()):
            raise AdminInvalid(f"The repository {repository!r} is not registered, so nothing can be limited to it. See the registered repositories with: forgecommand repo list. Nothing was changed.")

    # ================================================================================================= the preview
    def _titles(self, which: str, verb: str, target: str, params: Mapping[str, Any]) -> tuple[str, str]:
        noun = self._noun(which)
        if verb == "add":
            return f"Register the {noun} {target}", f"Register the {noun}"
        if verb == "remove":
            return f"Remove the {noun} {target} from the registry", f"Remove the {noun}"
        if verb == "assign":
            where = assignments_module.describe_target(str(params.get("to")))
            return (f"Allow the {noun} {target} for {where}" if params.get("effect", "allow") == "allow" else f"Deny the {noun} {target} for {where}"), "Assign it"
        if verb == "unassign":
            return f"Take the assignment of the {noun} {target} for {assignments_module.describe_target(str(params.get('to')))} away", "Take it away"
        if verb == "probe":
            return f"Check the {noun} {target}", "Check it"
        if verb == "approve_command":
            return f"Let agents run {str(params.get('asset'))[:80]} of the skill {target}", "Approve it"
        if verb == "revoke_command":
            return f"Revoke the approval {str(params.get('approval'))[:16]} to run a script of the skill {target}", "Revoke it"
        if verb == "adopt_variant":
            return f"Adopt the variant of the skill {target} for {str(params.get('kind'))[:48]} that task {str(params.get('task_id'))[:80]} wrote", "Adopt it"
        if verb == "revoke_variant":
            return f"Revoke the variant {str(params.get('variant'))[:16]} of the skill {target}", "Revoke it"
        if verb == "adopt_candidate":
            return f"Promote the candidate skill {target} that task {str(params.get('task_id'))[:80]} wrote", "Promote it"
        if verb == "add_starter":
            return f"Turn on the starter skill {target} for {assignments_module.describe_target(str(params.get('target')))}", "Turn it on"
        if params.get("accept_tools") is True:
            return f"Accept the tools of the {noun} {target}", "Accept the tools"
        if "read_only_tools" in params:
            return f"Mark the read-only tools of the connection {target}", "Mark the tools"
        if params.get("status") == "enabled" and set(params) <= {"based_on", "status", "actor", "override_reason"}:
            return f"Enable the {noun} {target}", f"Enable the {noun}"
        if params.get("status") == "disabled" and set(params) <= {"based_on", "status", "actor"}:
            return f"Disable the {noun} {target}", f"Disable the {noun}"
        return f"Change the {noun} {target}", f"Change the {noun}"

    @staticmethod
    def _detail_lines(which: str, entry: Mapping[str, Any] | None, verb: str = "") -> list[str]:
        """What the entry names, in words, for the person who confirms: values the registry already judged free of secrets."""
        if entry is None or verb in {"assign", "unassign", *COMMAND_VERBS, *VARIANT_VERBS, *CANDIDATE_VERBS, *STARTER_VERBS}:
            return []
        lines: list[str] = []
        if which == "skills":
            for label, key in (("Adapter kinds", "adapter_kinds"), ("Declared tools", "declared_tools"), ("Declared programs", "declared_executables")):
                if entry.get(key):
                    lines.append(_bounded(f"{label} (names only, they grant nothing): {', '.join(entry[key])}"))
            provenance = entry.get("provenance") or {}
            lines.append(_bounded(f"Came from: {provenance.get('kind', '?').replace('-', ' ')} {provenance.get('ref', '')}"))
        else:
            if entry.get("url"):
                lines.append(_bounded(f"Address (recorded; this change does not contact it): {entry['url']}"))
            if entry.get("command"):
                lines.append(_bounded(f"Program and arguments (run by the tool gateway only when assigned and its tools are accepted; this change does not start it): {' '.join(entry['command'])}"))
            lines.append(f"Key: {entry['auth_key']} (named only; its value is never read here)" if entry.get("auth_key") else "Key: none")
            if entry.get("declared_tools"):
                shown = entry["declared_tools"][:MAX_SHOWN_TOOLS]
                lines.append(_bounded(f"Declared tools ({len(entry['declared_tools'])}; names only, they grant nothing): {', '.join(shown)}" + (" ..." if len(entry["declared_tools"]) > len(shown) else "")))
        return lines

    def preview(self, intent_type: str, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        which, verb = split_intent(intent_type)
        if which == "assessments":
            return self.assessments.preview(verb, target, params, principal)
        if verb == "validate":
            return self._validate_preview(target, params)
        if verb == "probe":
            return self._probe_preview(target, params)
        uploaded = self._uploaded(params) if which == "skills" and verb == "add" and self._upload_form(params) else None          # (PX-1e: read and checked now; nothing is stored)
        updates, record, entry = self._update(which, verb, target, {**params, "digest": uploaded[2]} if uploaded else params, principal)
        candidate = _Candidate(uploaded[2], uploaded[1]) if uploaded else (getattr(self._adoption, "value", None) if verb in {"adopt_variant", "adopt_candidate", "add_starter"} else None)
        try:
            plan = self._registry_settings(candidate).plan(updates, record=record, enable_gate_applied=self._gate_applied(which, verb))
        except SettingsError as exc:
            raise AdminInvalid(str(exc)) from None
        blocked = plan.blocked
        if blocked is None and int(params.get("based_on", -1)) != plan.based_on:
            blocked = OUTDATED
        if blocked is None and not plan.changed:
            blocked = NOTHING_WOULD_CHANGE
        title, confirm = self._titles(which, verb, target, params)
        if verb in COMMAND_VERBS and entry is not None:
            details = self._command_lines(verb, target, entry)
        elif verb in VARIANT_VERBS and entry is not None:
            details = self._variant_lines(verb, target, entry, record)
        elif verb in CANDIDATE_VERBS and entry is not None:
            details = self._candidate_lines(target, entry)
        elif verb in STARTER_VERBS and entry is not None:
            details = self._starter_lines(target, entry, str(params["target"]))
        else:
            details = self._detail_lines(which, entry, verb)
        changes = [*plan.lines, *details] or [NOTHING_WOULD_CHANGE]
        warnings = list(plan.notes)
        if verb == "change" and params.get("override_reason") is not None:
            warnings.append(self._override_words(params))
        if which == "mcp" and verb == "change" and params.get("accept_tools") is True:
            warnings.append("Declaring the tools only records their names. It grants nothing and loads nothing into an agent; a later release decides what a declared tool may do.")
        if which == "mcp" and verb == "change" and "read_only_tools" in params:
            warnings.append("A mark is an administrator's statement that these tools only read. The controller cannot check it. After this, agents whose step is assigned this connection can call these tools through the controller's gateway.")
        if which == "mcp" and verb == "change" and params.get("accept_tools") is True and entry is not None:
            warnings.extend(self._dropped_marks(record, target, entry))
        if verb == "assign" and entry is not None and entry.get("status") not in assignments_module.ENABLED:
            warnings.append(f"The {self._noun(which)} {target} is {entry.get('status')}, not enabled, so this has no effect until it is enabled (forgecommand {'skill' if which == 'skills' else 'mcp'} enable {target}).")
        if which == "skills" and self._gives_skill(verb, params) and self._other_machine_approved():
            from .skill_loading import remote_fix_words          # (imported here: the loader brings in the agent runtime, which the rest of this module has no need of)
            warnings.append("An approved machine other than this one exists. Steps that run on another machine will not start while this skill is allowed, because skills are loaded only into work on this machine. "
                            "To let them start, use " + remote_fix_words(target) + ".")
        shown = _preview(title, changes, warnings=warnings, blocked=blocked, confirm=confirm)
        if uploaded and entry is not None:
            shown.update(self._upload_view(uploaded[0], uploaded[1], uploaded[2]))
            shown["changes"] = [*shown["changes"], f"The package is the one uploaded file, SKILL.md ({uploaded[0].size} bytes); its digest would be {uploaded[2][:12]}. It is stored only when you confirm."]
            if blocked is None:
                shown["plan_digest"] = self._upload_plan_digest(intent_type, target, uploaded[0], entry, params)
        if intent_type == "skills.approve_command":          # (FC-25.2: tells the page whether this approval is sent with a step-up proof; the workstation's own command line needs none)
            shown["step_up"] = {"required": principal is not None and getattr(principal, "auth_method", None) not in {"local", "socket"}, "purpose": intent_type, "target": target}
        return shown

    @staticmethod
    def _gives_skill(verb: str, params: Mapping[str, Any]) -> bool:
        """Whether the request makes a skill available to steps: turning a starter on, an allow assignment, or enabling a skill."""
        if verb == "add_starter":
            return True
        if verb == "assign":
            return params.get("effect", "allow") != "deny"
        return verb == "change" and params.get("status") == "enabled"

    def _other_machine_approved(self) -> bool:
        """Whether any machine other than this controller's own is approved (read from the machine records; nothing is written)."""
        return bool(self.db.query("SELECT 1 FROM machine_identities WHERE state='APPROVED' AND machine_id<>? LIMIT 1", (LOCAL_MACHINE_ID,)))

    # ================================================================================================= the execution
    def execute(self, intent_type: str, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        which, verb = split_intent(intent_type)
        if which == "assessments":
            return self.assessments.execute(verb, principal, target, params)
        if verb == "validate":
            return self._validate_execute(target, params, principal)
        if verb == "probe":
            return self._probe_execute(target, params, principal)
        uploaded = self._uploaded(params) if which == "skills" and verb == "add" and self._upload_form(params) else None          # (PX-1e: the staged file is read and checked again now)
        updates, record, entry = self._update(which, verb, target, {**params, "digest": uploaded[2]} if uploaded else params, principal)
        store = self._registry_settings()
        title, _ = self._titles(which, verb, target, params)
        if verb == "change" and params.get("override_reason") is not None:
            given = str(params["override_reason"]).strip()
            title = f"Override: {given}" if len(f"Override: {given}") <= 300 else given          # (the whole reason (at most 300 characters) is the reason of the audit row and the settings history, which keep 300 characters)
        if uploaded and entry is not None:          # PX-1e: judged before anything is stored (a refused confirm leaves the skill store as it was and the upload in place)
            resolved, files, would_be = uploaded
            try:
                ahead = self._registry_settings(_Candidate(would_be, files)).plan(updates, record=record)
            except SettingsError as exc:
                raise AdminError(str(exc)) from None
            if ahead.blocked is not None or int(params["based_on"]) != ahead.based_on:
                raise AdminError(ahead.blocked or OUTDATED)
            shown = params.get("plan_digest")
            if shown is None:
                raise AdminError("params.plan_digest is required: it binds the confirm to the change the preview showed. Make a preview and send its plan_digest back. Nothing was changed.")
            if shown != self._upload_plan_digest(intent_type, target, resolved, entry, params):
                raise AdminError(UPLOAD_CHANGED_WORDS)
            if self._skill_store().add_package(dict(files)) != would_be:
                raise AdminError(UPLOAD_STORE_WORDS)          # (the stored package is immutable; one no entry names is harmless)
        if verb == "adopt_candidate":
            promotable = getattr(self._adoption, "value", None)
            if promotable is None or self._skill_store().add_package(dict(promotable.files)) != promotable.package_digest:
                raise AdminError("The candidate's package could not be stored unchanged, so nothing was promoted. Try again.")          # (the stored package is immutable; one no entry names is harmless)
        if verb in STARTER_VERBS:
            started = getattr(self._adoption, "value", None)
            try:
                ahead = self._registry_settings(started).plan(updates, record=record)          # (judged before anything is stored: a refused turn-on leaves the skill store as it was)
            except SettingsError as exc:
                raise AdminError(str(exc)) from None
            if ahead.blocked is not None or int(params["based_on"]) != ahead.based_on:
                raise AdminError(ahead.blocked or OUTDATED)
            if started is None or self._skill_store().add_package(dict(started.files)) != started.package_digest:
                raise AdminError("The starter skill's package could not be stored unchanged, so nothing was turned on. Try again.")          # (the stored package is immutable; one no entry names is harmless)
        if verb == "adopt_variant":
            adoptable = getattr(self._adoption, "value", None)
            if adoptable is None or self._skill_store().add_package(dict(adoptable.files)) != adoptable.variant_digest:
                raise AdminError("The variant's package could not be stored unchanged, so nothing was adopted. Try again.")          # (the stored package is immutable; one no entry names is harmless)
        try:
            plan = store.plan(updates, record=record, enable_gate_applied=self._gate_applied(which, verb))
            done = store.change(updates, based_on=int(params["based_on"]), actor=principal.principal_id, reason=title[:300], may_remove_lock=False, enable_gate_applied=self._gate_applied(which, verb),
                                audit_extra=getattr(self._actor, "value", None))
        except SettingsError as exc:
            raise AdminError(str(exc)) from None
        result = {"kind": "skill" if which == "skills" else "mcp", "action": verb, "id": target, "version": done["version"], "was_version": done["was_version"], "changed": done["changed"],
                  "unchanged": done["unchanged"], "lines": [*plan.lines, *self._detail_lines(which, entry, verb)], "notes": list(plan.notes), "entry": self._slim(entry)}
        if uploaded:          # PX-1e: the registry write committed, so the upload is spent now (never before; a refused confirm leaves it until it expires).  Facts only, never content.
            self.service.spend_upload(uploaded[0])
            result["upload"] = {"upload_id": uploaded[0].upload_id, "purpose": UPLOAD_PURPOSE, "size": uploaded[0].size, "sha256": uploaded[0].sha256, "package": uploaded[2]}
        if verb in COMMAND_VERBS and entry is not None:
            result["approval"] = commands_module.view(entry, skill_module.by_id(record.skills).get(target))
        if verb in VARIANT_VERBS and entry is not None:
            result["variant"] = variants_module.view(entry, skill_module.by_id(record.skills).get(target), self._adapter_now(str(entry["adapter_kind"])))
            result["lines"] = [*plan.lines, *self._variant_lines(verb, target, entry, record)]
        if verb in CANDIDATE_VERBS and entry is not None:
            result["candidate"] = {"id": target, "status": entry["status"], "scope": entry["scope"], "owner": entry["owner"], "package": str(entry["digest"])[:12], "provenance": entry["provenance"]}
            result["lines"] = [*plan.lines, *self._candidate_lines(target, entry)]
        if verb == "change" and params.get("override_reason") is not None:
            result["notes"] = [*result["notes"], self._override_words(params)]
        if verb in STARTER_VERBS and entry is not None:
            result["starter"] = {"id": target, "version": entry["version"], "status": entry["status"], "scope": entry["scope"], "owner": entry["owner"], "package": str(entry["digest"])[:12], "provenance": entry["provenance"]}
            result["lines"] = [*plan.lines, *self._starter_lines(target, entry, str(params["target"]))]
            result["assignment"] = {"subject": assignments_module.subject_of(which, target), "target": params["target"], "effect": "allow"}
        if verb in {"assign", "unassign"}:
            result["assignment"] = {"subject": assignments_module.subject_of(which, target), "target": params["to"], "effect": params.get("effect", "allow") if verb == "assign" else None}
        if which == "skills" and verb in {"add", "change", "adopt_candidate", "add_starter"} and entry is not None:          # (FC-25.2: a promoted candidate is checked as part of the same request)
            before = skill_module.by_id(record.skills).get(target)
            if before is None or self._lint_inputs(before) != self._lint_inputs(entry):
                checked = self._lint_after_change(entry, principal)
                if checked:
                    result["lint"] = checked
                    result["notes"] = [*result["notes"], *self._lint_notes(target, checked)]
            unmatched = _lint().unmatched_note(entry)
            if unmatched:
                result["notes"] = [*result["notes"], unmatched]          # (a note, never a refusal: registration is not refused for checks, D-056)
        return result

    # ================================================================================================= the offers (FC-25.2, D-086)
    def offers(self, viewer: Any = None) -> dict[str, Any]:
        """GET /api/v1/skills/offers: every agent-created skill that is not enabled, derived now from the registry, the kept checks and the fixture runs (nothing is stored).  For each: its package checks (the
        result of ``skills.validate`` for each kind of agent tool it can reach), its newest fixture evidence (result, when, kind of agent tool), and whether it can be enabled now (a current passing run), in
        plain words.  Reading only.  A skill limited to a project is listed to a reader who may read that project (everyone else sees installation-wide ones only)."""
        record = self._current()
        if not record.readable:
            return {"readable": False, "offers": [], "words": "The stored settings could not be read, so no offer can be listed. An administrator can look at them with: forgecommand settings show."}
        context = self._lint_context()
        verdicts = _lint().SkillVerdicts(self.db)
        shown: list[dict[str, Any]] = []
        for entry in record.skills:
            if not candidates_module.is_agent_created(entry) or entry.get("status") == "enabled":
                continue
            scope = str(entry.get("scope"))
            if viewer is not None and scope.startswith("project:") and not (viewer.admin or viewer.can_read(scope[len("project:"):], None)):
                continue
            shown.append({"kind": "agent-created", **self._offer(entry, context, verdicts)})
        waiting = bool(shown)
        shown += self._starter_offers(record, viewer)
        return {"readable": True, "offers": shown, "words": None if waiting else "No agent-created skill is waiting: a skill an agent drafts appears here after a person promotes it."}

    def _starter_offers(self, record: Any, viewer: Any) -> list[dict[str, Any]]:
        """The starter skills the product ships (FC-45 D4) that are not turned on, derived now from the catalog and the registry (nothing is stored).  A starter whose id another skill uses is shown with the reason
        and cannot be turned on; one whose installed files are not the pinned ones is shown and cannot be turned on until ForgeCommand is reinstalled.  ``can_enable`` is whether the viewer is an administrator
        (the workstation's own reader is)."""
        administrator = viewer is None or bool(viewer.admin)
        known = skill_module.by_id(record.skills)
        offers: list[dict[str, Any]] = []
        for skill_id, name, version, _pinned in starter_skills.CURRENT:
            if _is_starter_entry(known.get(skill_id), skill_id):
                continue          # (turned on once: an ordinary registry entry now, enabled or disabled by the usual paths)
            description, words, clash = "", STARTER_WORDS, skill_id in known
            try:
                description = _starter_description(starter_skills.load(skill_id))
            except skill_module.SkillStoreRefused as exc:
                words, clash = str(exc), True
            if skill_id in known:
                words = STARTER_CLASH_WORDS
            offers.append({"kind": "starter", "id": skill_id, "name": name, "description": description, "version": version, "status": "off", "scope": None, "installation_wide": None, "owner": None,
                           "package": _pinned[:12], "from": starter_skills.ref(skill_id, version), "validation": {"state": "not_checked", "checks": []}, "evidence": {"state": "none", "runs": []},
                           "can_enable": administrator and not clash, "words": words})
        return offers

    def _offer(self, entry: Mapping[str, Any], context: Any, verdicts: Any) -> dict[str, Any]:
        skill_id = str(entry["id"])
        checks: list[dict[str, Any]] = []
        state = "not_checked"
        if context is not None:
            try:
                kept = verdicts.latest_for_entry(context[1], entry)
            except (ConductorError, OSError, ValueError):
                kept = []
            checks = [{"adapter_kind": row["adapter_kind"], "verdict": row["verdict"], "findings": len(row["findings"]),
                       "words": None if row["verdict"] == _lint().VERDICT_PASS else _lint().failure_words(row, 200)} for row in kept]
            if checks:
                state = "passed" if all(item["verdict"] == _lint().VERDICT_PASS for item in checks) else "failed"
        evidence: list[dict[str, Any]] = []
        passing = False
        if context is not None:
            from . import skill_fixtures
            try:
                view = skill_fixtures.view(self.db, context[0], entry, context[1])
            except ConductorError:
                view = {"ok": False, "fixtures": []}
            for item in view.get("fixtures", []):
                evidence += [{"fixture": item["name"], "adapter_kind": row["adapter_kind"], "result": row["result"], "when": row["created_at"], "current": bool(row["current"]),
                              "evidence_verifies": bool(row["evidence_verifies"])} for row in item.get("latest", [])]
            passing = self._passing_evidence(entry, {})
        if passing:
            words = "A current fixture run of this package passed, so an operator can enable it now."
        elif not evidence:
            words = (f"No fixture has been run for this package yet, so it cannot be enabled by an operator. An administrator can run its fixtures at the workstation command line "
                     f"({candidates_module.FIXTURE_RUN_COMMAND} {skill_id} --endpoint your-endpoint --reason \"checking the candidate\"); then enable it here.")
        else:
            words = (f"No current fixture run of this package passes (a result is current only for this exact package), so an operator cannot enable it yet. An administrator can run the fixtures again at the "
                     f"workstation command line ({candidates_module.FIXTURE_RUN_COMMAND} {skill_id}), or enable it with a recorded reason.")
        return {"id": skill_id, "name": entry.get("name"), "scope": entry.get("scope"), "status": entry.get("status"), "installation_wide": entry.get("scope") == "deployment",
                "owner": entry.get("owner"), "package": str(entry.get("digest"))[:12], "from": (entry.get("provenance") or {}).get("ref"),
                "validation": {"state": state, "checks": checks}, "evidence": {"state": "passing" if passing else ("none" if not evidence else "not_passing"), "runs": evidence[:12]},
                "can_enable": passing, "words": words}

    # ================================================================================================= the tool-server probe (FC-20.5b)
    @staticmethod
    def _slim(entry: Mapping[str, Any] | None) -> Any:
        """The entry as a result shows it: a long list of declared tools is cut (the whole list is in the settings), so a result never outgrows what an intent keeps."""
        if not isinstance(entry, Mapping) or len(entry.get("declared_tools") or []) <= MAX_SHOWN_TOOLS:
            return entry
        return {**entry, "declared_tools": list(entry["declared_tools"][:MAX_SHOWN_TOOLS]), "declared_tools_count": len(entry["declared_tools"])}

    def _connection(self, target: str) -> tuple[Any, dict[str, Any]]:
        record = self._registry_settings().current()
        if not record.readable:
            raise AdminInvalid("The stored settings could not be read, so a tool-server connection cannot be checked until an administrator fixes them (forgecommand settings show).")
        entry = skill_module.by_id(record.mcp_connections).get(target)
        if entry is None:
            raise AdminInvalid(f"There is no tool-server connection called {target!r}. The list may be out of date: look at it again. Nothing was changed.")
        return record, entry

    def _prober(self) -> Any:
        module = _probe()
        return module.McpProber(self.db, lambda: self.service.admin.keys.store, **{"start_programs": True, **self.probe_seams})          # (the operator's check also starts a started program, in its sandbox)

    @staticmethod
    def _probe_blocked(entry: Mapping[str, Any]) -> str | None:
        """Why a connection is not probed at all (plain words, nothing started or sent), or ``None``.  A started program with a key is refused in words here (keys are not delivered to started programs yet)."""
        if entry.get("kind") == "managed-stdio":
            if not entry.get("command"):
                return _probe().NOT_CHECKED_STDIO[0].upper() + _probe().NOT_CHECKED_STDIO[1:] + ". Nothing was started."
            if entry.get("auth_key"):
                return _probe().STARTED_KEY_WORDS[0].upper() + _probe().STARTED_KEY_WORDS[1:]
            return None
        if entry.get("kind") != "external-http" or not entry.get("url"):
            return _probe().NOT_CHECKED_STDIO[0].upper() + _probe().NOT_CHECKED_STDIO[1:] + ". Nothing is sent."
        return None

    def _probe_preview(self, target: str, params: Mapping[str, Any]) -> dict[str, Any]:
        record, entry = self._connection(target)
        blocked = None
        if int(params.get("based_on", -1)) != record.version:
            blocked = OUTDATED
        else:
            blocked = self._probe_blocked(entry)
        if entry.get("kind") == "managed-stdio":
            program = _bounded(str((entry.get("command") or [""])[0]))
            extra = len(entry.get("command") or []) - 1
            with_args = f" (with {extra} argument{'s' if extra != 1 else ''})" if extra > 0 else ""
            changes = [f"Start the program {program}{with_args} of the tool-server connection {target} inside a sandbox, ask which tools it lists, and stop it again. Keep what it says as a health record.",
                       "The sandbox has no network, none of this controller's files and none of any project's files, and a bare environment; the program is stopped when the check ends, whatever happened.",
                       "The controller sends three messages: initialize, the notice that it is initialized, and the tools/list question (every page, up to 10 pages and 500 tools). It never calls a tool.",
                       "No key is sent: keys are not delivered to started programs, so a connection that names one is refused (nothing is started).",
                       "Only the tools' names are kept. No setting changes."]
            return _preview(f"Check the started tool-server connection {target}", changes, blocked=blocked, confirm="Start it and check")
        changes = [f"Ask the tool server at {_bounded(str(entry.get('url')))} which tools it lists, and keep what it says as a health record.",
                   "The controller sends three messages: initialize, the notice that it is initialized, and the tools/list question (every page, up to 10 pages and 500 tools). It never calls a tool.",
                   "The controller works out first whether the address is on this machine or the private network (local) or anywhere else (a cloud target). A cloud target is checked against the "
                   "cloud policy immediately before each message, needs https, and is refused (nothing sent) when cloud connections are off, locked, or not granted to the project.",
                   (f"The stored key {entry['auth_key']} is read just before each message and sent only to this address's host; its value is never shown or kept." if entry.get("auth_key")
                    else "No key is sent."),
                   "Only the tools' names are kept. No setting changes."]
        return _preview(f"Check the tool-server connection {target}", changes, blocked=blocked, confirm="Check it")

    def prepare(self, intent_type: str, principal: Any, target: str, params: Mapping[str, Any]) -> None:
        """The network work of ``mcp.probe``, done after the request is authorized and before the execution lock is taken (a probe can take 30 seconds and the lock is shared with scheduling).
        Its result is used by the execute step of the same request.  Nothing is sent for a request that is out of date, a connection that is not stored or one that is not reached at an address."""
        self._prepared.value = None
        if split_intent(intent_type) == ("assessments", "probe"):
            return self.assessments.prepare("probe", principal, target, params)
        if split_intent(intent_type) != ("mcp", "probe"):
            return
        try:
            record = self._registry_settings().current()
            entry = skill_module.by_id(record.mcp_connections).get(target) if record.readable else None
            if entry is None or self._probe_blocked(entry) or int(params.get("based_on", -1)) != record.version:
                return
            self._prepared.value = (target, _probe().target_digest(entry), self._prober().probe(entry))
        except Exception:        # noqa: BLE001 - whatever went wrong, the request ends with plain words in execute and nothing is recorded
            self._prepared.value = (target, None, None)

    def _probe_execute(self, target: str, params: Mapping[str, Any], principal: Any) -> dict[str, Any]:
        record, entry = self._connection(target)
        if int(params.get("based_on", -1)) != record.version:
            raise AdminError(OUTDATED)
        blocked = self._probe_blocked(entry)
        if blocked:
            raise AdminError(blocked)
        prepared, self._prepared.value = getattr(self._prepared, "value", None), None
        if prepared is None or prepared[0] != target:
            raise AdminError("The check was not run, so nothing was recorded. Send the request again.")
        _name, digest, result = prepared
        if result is None:
            raise AdminError("The check could not be completed, so nothing was recorded. Try again; if it keeps failing, see the controller's log.")
        if digest != _probe().target_digest(entry):
            raise AdminError(f"The connection's {'command' if entry.get('kind') == 'managed-stdio' else 'address'} changed while it was being checked, so nothing was recorded. Check it again.")
        actor = getattr(principal, "principal_id", None) or "controller"
        row = self._results().record(target, result, actor=actor)
        health = _probe().health_view(entry, self._results())
        started = entry.get("kind") == "managed-stdio"
        where = ("The program ran in a sandbox with no network and was stopped again." if started else
                 {True: "The address is on this machine or the private network (local).", False: "The address is outside this machine and the private network, so it is a cloud target."}.get(result.local))
        lines = [f"Checked the tool-server connection `{target}`: {result.words}.", *([where] if where else []), "The result is kept as a health record. Nothing in the registry changed."]
        notes = []
        if result.ok and result.tool_count and result.described < result.tool_count:
            notes.append(f"{result.tool_count - result.described} of the {result.tool_count} tools came without a description.")
        names = list(result.tool_names)
        probe = {"sequence_id": row["sequence_id"], "ok": result.ok, "outcome": result.outcome, "words": result.words, "checked_at": row["probed_at"], "local": result.local,
                 "requests_sent": result.requests_sent, "tool_count": result.tool_count, "tools": names[:MAX_SHOWN_TOOLS], "tools_shown": min(len(names), MAX_SHOWN_TOOLS),
                 "tools_digest": result.tools_digest, "descriptions_counted": result.described, "schemas_counted": result.with_schema}
        return {"kind": "mcp", "action": "probe", "id": target, "version": record.version, "was_version": record.version, "changed": False, "unchanged": True, "lines": lines, "notes": notes,
                "entry": self._slim(entry), "probe": probe, "health": {key: value for key, value in health.items() if key != "tools"}}

    # ================================================================================================= the skill lint (FC-20.5a)
    def _lint_context(self) -> tuple[Any, Any] | None:
        """``(settings, skill store)`` for a lint, or ``None`` when the configuration or the store cannot be read (nothing is then checked)."""
        try:
            from .config import Settings
            settings = Settings.from_root(self.service.root)
            store = self.service.skill_store()
        except (ConductorError, OSError, ValueError):
            return None
        return None if store is None else (settings, store)

    @staticmethod
    def _lint_inputs(entry: Mapping[str, Any]) -> tuple[Any, ...]:
        """What a skill's checks depend on in the registry entry (the package, the declarations and the kinds of agent tool it is for); a change to any of them is checked again."""
        return (entry.get("digest"), tuple(sorted(entry.get("declared_tools") or [])), tuple(sorted(entry.get("declared_executables") or [])), tuple(sorted(entry.get("adapter_kinds") or [])))

    def _refused_view(self, kind: str, identity: str, reason: str) -> dict[str, Any]:
        """A check that could not be made because no format adapter prepares the skill for this kind of agent tool (or the adapter refused): shown as a failure, never kept."""
        return {"adapter_kind": kind, "adapter_identity": identity, "verdict": _lint().VERDICT_FAIL, "linter_version": _lint().LINTER_VERSION, "checked_now": False,
                "findings": [{"rule": _lint().RULE_FORMAT, "severity": _lint().FAILURE, "message": reason[:300]}]}

    def _lint_after_change(self, entry: Mapping[str, Any], principal: Any) -> list[dict[str, Any]]:
        """Verdicts for a new or changed package or set of declarations, for every configured kind of agent tool the skill can reach and whose identity is known.  Never refuses or undoes the change: a lint that
        cannot be made (no identity, a package that cannot be read) records nothing and the skill is checked when a step needs it."""
        context = self._lint_context()
        if context is None:
            return []
        settings, store = context
        verdicts = _lint().SkillVerdicts(self.db)
        actor = getattr(principal, "principal_id", None) or "controller"
        out: list[dict[str, Any]] = []
        try:
            reachable = _lint().reachable_kinds(entry)
            for kind, identity in _lint().configured_adapters(settings):
                if kind not in reachable:
                    continue          # (a skill declared for other kinds of agent tool is never given to this one, so there is nothing to check for it)
                try:
                    kept, worked_out = verdicts.lint(store, entry, kind, identity, actor=actor)
                except (_adapters().NoAdapter, _adapters().AdapterRefused) as exc:
                    out.append(self._refused_view(kind, identity, str(exc)))
                    continue
                out.append(self._verdict_view(kept, worked_out))
        except (ConductorError, OSError, ValueError):
            return out
        return out

    @staticmethod
    def _verdict_view(kept: Mapping[str, Any], worked_out: bool) -> dict[str, Any]:
        return {"adapter_kind": kept["adapter_kind"], "adapter_identity": kept["adapter_identity"], "verdict": kept["verdict"], "findings": list(kept["findings"]),
                "linter_version": kept["linter_version"], "checked_now": worked_out}

    @staticmethod
    def _lint_notes(target: str, checked: list[Mapping[str, Any]]) -> list[str]:
        notes = []
        for item in checked:
            if item["verdict"] != _lint().VERDICT_PASS:
                notes.append(f"The skill {target} did not pass its checks for the agent tool {item['adapter_kind']}: {_lint().failure_words(item, 200)} "
                             f"A step is not given it until this is fixed (forgecommand skill validate {target}).")
        return notes

    def _validate_target(self, target: str) -> tuple[Any, dict[str, Any]]:
        record = self._registry_settings().current()
        if not record.readable:
            raise AdminInvalid("The stored settings could not be read, so a skill cannot be checked until an administrator fixes them (forgecommand settings show).")
        entry = skill_module.by_id(record.skills).get(target)
        if entry is None:
            raise AdminInvalid(f"There is no skill called {target!r}. The list may be out of date: look at it again. Nothing was changed.")
        return record, entry

    def _validate_preview(self, target: str, params: Mapping[str, Any]) -> dict[str, Any]:
        record, entry = self._validate_target(target)
        context = self._lint_context()
        adapters = _lint().reachable_adapters(context[0], entry) if context is not None else []
        blocked = None
        if int(params.get("based_on", -1)) != record.version:
            blocked = OUTDATED
        elif context is None or not adapters:
            blocked = ("Nothing can be checked yet: the controller could not tell which version of the agent program it uses, so there is no agent tool to check the skill against. "
                       "Check that the agent program is installed (forgecommand doctor). The skill is checked when a step needs it.")
        elif not context[1].has(str(entry["digest"])):
            blocked = "The skill's stored package is missing or damaged, so it cannot be checked. Store the package again (forgecommand skill edit " + target + " --package followed by its folder)."
        changes = [f"Check the skill `{target}` against each kind of agent tool it can reach (the kinds it is declared for, or every kind when it names none), as its format adapter prepares it, and keep the results.",
                   *[f"Agent tool: {kind} (identity {identity[:12]})" for kind, identity in adapters],
                   "A result is kept for each. Nothing is run, no setting or status changes, and a skill that fails is not disabled."]
        return _preview(f"Check the skill {target}", changes, blocked=blocked, confirm="Check it")

    def _validate_execute(self, target: str, params: Mapping[str, Any], principal: Any) -> dict[str, Any]:
        record, entry = self._validate_target(target)
        if int(params.get("based_on", -1)) != record.version:
            raise AdminError(OUTDATED)
        context = self._lint_context()
        adapters = _lint().reachable_adapters(context[0], entry) if context is not None else []
        if context is None or not adapters:
            raise AdminError("Nothing can be checked yet: the controller could not tell which version of the agent program it uses. Check that the agent program is installed (forgecommand doctor).")
        settings, store = context
        verdicts = _lint().SkillVerdicts(self.db)
        actor = getattr(principal, "principal_id", None) or "controller"
        shown: list[dict[str, Any]] = []
        try:
            for kind, identity in adapters:
                try:
                    kept, worked_out = verdicts.lint(store, entry, kind, identity, actor=actor)
                except (_adapters().NoAdapter, _adapters().AdapterRefused) as exc:
                    shown.append(self._refused_view(kind, identity, str(exc)))
                    continue
                shown.append(self._verdict_view(kept, worked_out))
        except skill_module.SkillStoreRefused as exc:
            raise AdminError(f"The skill's stored package could not be read ({str(exc)[:200]}), so it was not checked.") from None
        lines = [f"The skill {target} {'passed' if item['verdict'] == _lint().VERDICT_PASS else 'did not pass'} its checks for the agent tool {item['adapter_kind']}." for item in shown]
        return {"kind": "skill", "action": "validate", "id": target, "version": record.version, "was_version": record.version, "changed": False, "unchanged": True, "lines": lines,
                "notes": [], "entry": entry, "verdicts": shown, "linter_version": _lint().LINTER_VERSION}
