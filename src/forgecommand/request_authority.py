"""Who may see, and who may act on, a request, its plan, its tasks and their reviews (D-032, extended by D-033 / Stage 17a.1).

This is the one place the rule lives.  A caller asks for a *viewer* (what one signed-in principal may do) and then asks the viewer:

* ``can_read(project, asker)``: may this principal see the work that ``asker`` asked for in ``project``?
* ``level(project, asker)``: what may it do with that work: nothing (0), ``read`` (1), ``edit`` (2), ``review`` (3) or ``approve`` (4)?

What decides it, in this order:

1. The operator at the workstation (a local or socket identity) is an administrator, as before.
2. **Until the first account exists** (nothing was ever set up), D-032's interim rule holds unchanged: any *human* principal sees and acts on
   every request; a non-human principal sees everything but acts only on what it asked itself.
3. **Once one account exists** the interim rule ends for good:
   * a disabled account sees and does nothing;
   * an administrator account sees and does everything;
   * an operator account has full control of what it asked for from any of its own devices, full control of the projects it owns
     (the account whose request created the project, or whoever an administrator named), and on any other project exactly the level
     it was granted, if any;
   * a device that belongs to no account, and any non-human principal, sees and acts on nothing but what that same principal asked.

The scope check (what the device may do at all) and the human-only check stay in the intent pipeline: this module decides ownership and
level, not scope.  Nothing here trusts a request body, a worker or a model.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping

from . import accounts as acc
from .accounts import LEVEL_RANK, LEVEL_WORDS, LEVELS
from .errors import ConductorError
from .new_projects import FOLDER_REPOSITORY

READ, EDIT, REVIEW, APPROVE = (LEVEL_RANK[name] for name in LEVELS)
_LEVEL_NAMES = {rank: name for name, rank in LEVEL_RANK.items()}


@dataclass(frozen=True)
class GroupProject:
    """The projects of a set of work across a group's repositories: the group's members when the work was asked for (D-041).

    It stands where a project name stands: ``Viewer.level(GroupProject(...), asker)`` is the least level the principal holds on any member, and the principal's own request never adds
    to it (asking for group work gives no approve level), except that the person who asked may always read what they asked for."""
    members: tuple[str, ...]


def level_name(rank: int) -> str:
    return "no access" if rank <= 0 else _LEVEL_NAMES.get(rank, "no access")


class Viewer:
    """What one principal may see and do.  Built per request from the durable account facts; cheap, and never cached across requests."""

    def __init__(self, db: Any, principal_id: str, *, is_local: bool, is_human: bool, first_askers: Callable[[], Mapping[str, str]] | None = None) -> None:
        self.db = db
        self.principal_id = principal_id
        self.is_local = bool(is_local)
        self.is_human = bool(is_human)
        self._first_askers = first_askers
        self._first_cache: Mapping[str, str] | None = None
        self.legacy = not acc.accounts_exist(db)
        self.account: dict[str, Any] | None = None if self.is_local else acc.account_of_principal(db, principal_id)
        self.devices: frozenset[str] = frozenset() if self.account is None else acc.devices_of(db, self.account["account_id"])
        self.grants: dict[str, int] = {} if self.account is None else acc.grants_of(db, self.account["account_id"])

    @classmethod
    def for_account(cls, db: Any, account_id: str, *, first_askers: Callable[[], Mapping[str, str]] | None = None) -> "Viewer":
        """The viewer of an account as it stands now, whatever device it used (FC-21.1: a person's earlier confirmation is judged again from the account's own facts, not from a device).
        An account that does not exist has no account and so sees and does nothing.  Without ``first_askers`` ownership is read only from a recorded owner, so nothing is written."""
        viewer = cls(db, f"account:{account_id}", is_local=False, is_human=True, first_askers=first_askers)
        viewer.account = acc.account_by_id(db, account_id)
        viewer.devices = frozenset() if viewer.account is None else acc.devices_of(db, account_id)
        viewer.grants = {} if viewer.account is None else acc.grants_of(db, account_id)
        return viewer

    # ---- who this is
    @property
    def blocked(self) -> bool:
        """The account is disabled: nothing is shown and nothing is done."""
        return not self.is_local and self.account is not None and self.account["state"] != "active"

    @property
    def admin(self) -> bool:
        return self.is_local or (self.account is not None and self.account["state"] == "active" and self.account["role"] == "admin")

    @property
    def admin_view(self) -> bool:
        """May see administrators' material (sign-in activity, every task): an administrator, or a person's device before any account exists."""
        return self.admin or (self.legacy and self.is_human and not self.blocked)

    @property
    def sees_all(self) -> bool:
        return not self.blocked and (self.admin or self.legacy)

    @property
    def acts_all(self) -> bool:
        return not self.blocked and (self.admin or (self.legacy and self.is_human))

    @property
    def operator(self) -> bool:
        """May use the controls that are not about one project's work (the safety bar, repository pauses, the Fleet): an operator or an admin.

        A non-human principal is judged by its scope alone, as before; a person's device that belongs to no account is not an operator once accounts exist."""
        if self.blocked:
            return False
        return self.admin or self.legacy or not self.is_human or self.account is not None

    @property
    def registry_operator(self) -> bool:
        """FC-25.2 (D-086): may manage the installation-wide skill and tool registry: a person whose device or sign-in belongs to an ACTIVE account of role operator or admin.

        Not the workstation (it has its own command line), not automation, not the emergency administrator (the callers refuse those first), not a device that belongs to no account, and nobody
        before the first account exists (the legacy rule stays exactly as it was).  ``operator`` and ``admin`` keep their meanings."""
        if self.is_local or self.legacy or not self.is_human or self.account is None:
            return False
        return self.account["state"] == "active" and self.account["role"] in acc.ROLES

    @property
    def name(self) -> str | None:
        return None if self.account is None else str(self.account["name"])

    # ---- what it owns
    def is_own(self, asker: str | None) -> bool:
        """True when ``asker`` is this principal or another device of the same person."""
        if asker is None:
            return False
        return asker == self.principal_id or (self.account is not None and asker in self.devices)

    def _askers(self) -> Mapping[str, str]:
        if self._first_cache is None:
            try:
                self._first_cache = dict(self._first_askers()) if self._first_askers is not None else {}
            except Exception:  # noqa: BLE001 - an unreadable request store means no derived owner (fail closed)
                self._first_cache = {}
        return self._first_cache

    def owns(self, project: str | None) -> bool:
        """True when this person owns ``project``: the account an administrator named, else the account whose request created it (B-X1: asking in an existing project never makes the asker its owner)."""
        if not project or self.account is None or self.account["state"] != "active":
            return False
        assigned = acc.assigned_owner(self.db, project)
        if assigned is not None:
            return assigned == self.account["account_id"]
        first = self._askers().get(project)
        if first is None:
            return False
        owner = acc.account_of_principal(self.db, first)
        if owner is None:
            return False
        acc.remember_first_owner(self.db, project, str(owner["account_id"]))
        return owner["account_id"] == self.account["account_id"]

    # ---- what it may do
    def _group_level(self, group: GroupProject, asker: str | None) -> int:
        if self.blocked:
            return 0
        if self.acts_all:
            return APPROVE
        if not group.members:
            return 0
        least = 0 if self.account is None else min(self.level(member, None) for member in group.members)
        return max(least, READ) if self.is_own(asker) else least

    def lacking(self, group: GroupProject, level: int) -> list[str]:
        """The members of a group on which this principal does not hold ``level`` (never counting a request's own approve)."""
        if self.blocked:
            return list(group.members)
        if self.acts_all:
            return []
        return [member for member in group.members if self.account is None or self.level(member, None) < level]

    def level(self, project: str | GroupProject | None, asker: str | None) -> int:
        """The most this principal may do with work ``asker`` asked for in ``project``: 0, READ, EDIT, REVIEW or APPROVE."""
        if isinstance(project, GroupProject):
            return self._group_level(project, asker)
        if self.blocked:
            return 0
        if self.acts_all or self.is_own(asker):
            return APPROVE
        if self.account is None or not project:
            return 0
        return APPROVE if self.owns(project) else self.grants.get(project, 0)

    def own_level(self, project: str | None) -> int:
        """What this person's OWN rights on ``project`` give, as a rank (ECO-D-215): APPROVE when the person owns it, else the level of a grant to its account, else 0.

        Unlike ``level``, being an administrator adds nothing here, and neither does having asked for some work.  The workstation, a device with no account, a disabled account and a project with no
        id all get 0."""
        if self.is_local or self.blocked or self.account is None or not project:
            return 0
        return APPROVE if self.owns(project) else self.grants.get(project, 0)

    def can_read(self, project: str | None, asker: str | None) -> bool:
        if self.blocked:
            return False
        return self.sees_all or self.level(project, asker) >= READ

    def may_ask_all(self, members: list[str] | tuple[str, ...]) -> bool:
        """May this principal ask for work across all of ``members`` (D-041: edit access on every one)?"""
        return bool(members) and all(self.may_ask(member) for member in members)

    def may_ask(self, project: str | None) -> bool:
        """May this principal ask for new work in the existing ``project`` (D-042, F-091)?  It needs at least the edit level on the project itself (its owner, a grant, an
        administrator, the workstation).  A request this principal made earlier never counts: that is how it came to hold approve on its own work, not a right to ask.
        Until the first account exists the interim rule (D-032) holds unchanged.  A new project is not judged here: it is open to anyone signed in."""
        if self.blocked:
            return False
        if self.acts_all or self.legacy:
            return True
        if self.account is None or not project:
            return False
        return self.level(project, None) >= EDIT

    def can(self, project: str | None, asker: str | None, level: str) -> bool:
        return self.level(project, asker) >= LEVEL_RANK[level]

    def access(self, project: str | None, asker: str | None) -> dict[str, Any]:
        """The words and flags a card needs: how much access this reader has to one piece of work, and how."""
        have = self.level(project, asker)
        mine = self.is_own(asker)
        return {"level": level_name(have), "mine": mine, "shared": bool(have) and not mine and not self.acts_all, "can": {name: have >= rank for name, rank in LEVEL_RANK.items()}}

    def may_grant_cloud(self, project: str | None, *, new_project: bool = False, asker: str | None = None) -> bool:
        """May this person let ``project`` use cloud connections (F-065)?  The workstation, an administrator, an operator holding ``approve`` on an existing
        repository, or, for a project that does not exist yet, the person who asked for it (who becomes its owner, D-033).  Everything else fails closed."""
        if self.blocked or not (self.is_local or self.is_human):
            return False
        if FOLDER_REPOSITORY.fullmatch(str(project)):
            # FC-37.13c2b: a person's own folder may use cloud connections only when the request is its own person's (or the workstation's) and the caller has judged the digest of the files that were checked.
            # No asker means False, an administrator is not exempt, and ``CloudAccess.grant`` refuses a folder by id whatever this says.
            return asker is not None and (self.is_local or (self.account is not None and self.account["state"] == "active" and self.is_own(asker)))
        if self.is_local or self.acts_all:
            return True
        if self.account is None or self.account["state"] != "active":
            return False
        if new_project:
            return asker is None or self.is_own(asker)
        return bool(project) and self.level(project, None) >= APPROVE

    def may_turn_off_cloud(self, project: str | None) -> bool:
        """May this person turn ``project``'s cloud access off (FC-37.15a)?  Anyone who may ask for work in it (``may_ask``: its owner, edit access or more), the workstation and
        administrators; a request the person made earlier does not count.  Turning cloud ON stays ``may_grant_cloud``.  Everything else fails closed."""
        if self.blocked or not (self.is_local or self.is_human):
            return False
        if self.is_local or self.acts_all:
            return True
        return self.may_ask(project)

    def project_level(self, project: str) -> int:
        """The level on a project's work this person was given (or has as its owner): what it may pass on to others."""
        return self.level(project, None)

    def readable_projects(self, projects: list[str]) -> set[str]:
        return {project for project in projects if self.can_read(project, None)}


class Authority:
    """Builds viewers over the controller database.  ``first_askers`` yields {project: the device of its first request} (the request files)."""

    def __init__(self, db: Any, *, first_askers: Callable[[], Mapping[str, str]] | None = None) -> None:
        self.db = db
        self.first_askers = first_askers

    def viewer(self, principal_id: str, *, is_local: bool, is_human: bool) -> Viewer:
        return Viewer(self.db, principal_id, is_local=is_local, is_human=is_human, first_askers=self.first_askers)


# ------------------------------------------------------------------------------------------------ refusals
ATTACH_NOTE = "(example name: use the person's account name; list the accounts with: forgecommand account list)"


def _attach_hint(device: str) -> str:
    return f"An administrator can attach it at the workstation: {acc.attach_command(device, 'Sam')} {ATTACH_NOTE}"


def refusal(viewer: Viewer, *, what: str, level: str, project: str | None = None) -> str:
    """The plain refusal: what failed, why it matters, what to do.  It never says whether a hidden record exists."""
    if viewer.blocked:
        return ("Your account is disabled, so nothing can be changed from this device. An administrator can enable it again at the workstation: "
                f"forgecommand account enable {acc.oc._q(str(viewer.name))}")
    if isinstance(project, GroupProject):
        return group_refusal(viewer, what=what, level=level, members=list(project.members))
    if not viewer.is_human and viewer.account is None:
        return (f"This {what} was made by a different person or device, and only a person's own access token (or the operator at the workstation) can change it. "
                "Automation and services cannot. Ask from a person's device, or from the workstation.")
    if viewer.account is None:
        return (f"This {what} was made by someone else, and this device does not belong to a person's account yet, so it can only change what it asked for itself. "
                + _attach_hint(viewer.principal_id))
    return (f"This {what} is not yours and your access to its project is not high enough for that: it needs {level} access (you can {LEVEL_WORDS[level]} at that level). "
            "Ask the project's owner or an administrator to share the project with you at that level.")


def ask_refusal(viewer: Viewer, project: str | None) -> str:
    """The plain refusal for asking for work in a project the asker may not change (D-042, F-091): what failed, why it matters, what to do."""
    if viewer.blocked:
        return refusal(viewer, what="request", level="edit", project=project)
    name = f"'{str(project)[:80]}'" if project else "that project"
    if viewer.account is None:
        return (f"You cannot ask for work in {name}: this device does not belong to a person's account yet, and work in an existing project needs at least edit access to it. "
                + _attach_hint(viewer.principal_id))
    return (f"You cannot ask for work in {name}: asking for work needs at least edit access to the project, and you do not have it. Nothing was planned or started. "
            "Ask the project's owner or an administrator to share the project with you at edit level, or ask for work in a project of your own.")


def _names(members: list[str]) -> str:
    shown = ", ".join(members[:5])
    return shown + (f" and {len(members) - 5} more" if len(members) > 5 else "")


def ask_group_refusal(viewer: Viewer, members: list[str]) -> str:
    """The plain refusal for asking for work across a group the asker does not have edit access to in full (D-041, D-042)."""
    lacking = [member for member in members if not viewer.may_ask(member)]
    if viewer.blocked or viewer.account is None:
        return ask_refusal(viewer, lacking[0] if lacking else None)
    return (f"You cannot ask for work across this group: it needs at least edit access to every repository in it, and you do not have it on {_names(lacking)}. "
            "Nothing was planned or started. Ask the owner of those projects or an administrator to share them with you at edit level, or ask for work in the projects you can change.")


def group_refusal(viewer: Viewer, *, what: str, level: str, members: list[str]) -> str:
    """The plain refusal for a decision on a set of work across a group (confirming its plan, approving or rejecting its changes): it needs the level on EVERY member."""
    lacking = viewer.lacking(GroupProject(tuple(members)), LEVEL_RANK[level])
    if viewer.blocked:
        return refusal(viewer, what=what, level=level)
    if viewer.account is None:
        return (f"This {what} spans several repositories, and this device does not belong to a person's account, so it cannot {LEVEL_WORDS[level]}. " + _attach_hint(viewer.principal_id))
    return (f"This {what} spans several repositories and needs {level} access on every one of them (you can {LEVEL_WORDS[level]} at that level), and you do not have it on {_names(lacking)}. "
            "Asking for the work never gives approve access, so the person who asked needs it too. Ask the owner of those projects or an administrator to share them with you at that level.")


def not_shared(what: str = "request") -> str:
    return (f"This {what} is not shared with you, or it does not exist. If it should be yours, ask the person who made it or an administrator to share its project with you.")


def require(owner: str | None, actor: str, *, is_local: bool, is_human: bool, authority: Authority, what: str = "request", project: str | None = None,
            level: str = "edit") -> Viewer:
    """Raise the plain refusal unless ``actor`` may do ``level`` things with the ``what`` that ``owner`` asked for in ``project``.  Returns the viewer."""
    viewer = authority.viewer(actor, is_local=is_local, is_human=is_human)
    if viewer.level(project, owner) >= LEVEL_RANK[level]:
        return viewer
    if not viewer.blocked and not viewer.can_read(project, owner) and viewer.account is not None:
        raise ConductorError(not_shared(what))
    if isinstance(project, GroupProject):
        raise ConductorError(group_refusal(viewer, what=what, level=level, members=list(project.members)))
    raise ConductorError(refusal(viewer, what=what, level=level, project=project))


def names(owner: str | None, actor: str | None) -> dict[str, Any]:
    """The audit details that name who acted and, when it is someone else, who originally asked."""
    details: dict[str, Any] = {}
    if actor:
        details["acting_principal"] = str(actor)[:128]
        if owner and owner != actor:
            details["original_asker"] = str(owner)[:128]
    return details


# ------------------------------------------------------------------------------------------------ work project roles (FC-30)
# A work project's role maps onto the levels above: viewer = read; collaborator = edit and review; owner = approve.  The role only ever NARROWS: whatever reaches a repository (asking for work,
# linking a repository, starting a queued instruction, answering a decision that would run there) is also judged by the rules above for that repository, when it runs.
WORK_PROJECT_ROLES = ("viewer", "collaborator", "owner")
WORK_PROJECT_ROLE_LEVEL: dict[str, int] = {"viewer": READ, "collaborator": REVIEW, "owner": APPROVE}


def work_project_standing(viewer: Viewer, role: str | None) -> tuple[bool, int]:
    """(may read, level) on one work project for a viewer whose role in it is ``role`` (``None``: not a member).

    The workstation and administrators read and act on every work project, as does any person's device before the first account exists; a non-human principal in that interim reads every work
    project but acts only through a role it holds.  A disabled account, and a non-member in any other case, sees nothing (the caller answers "not found", as for a project that does not exist)."""
    if viewer.blocked:
        return False, 0
    if viewer.acts_all:
        return True, APPROVE
    held = WORK_PROJECT_ROLE_LEVEL.get(role or "", 0)
    return (viewer.sees_all or held > 0), held


# ------------------------------------------------------------------------------------------------ the level every intent needs
# ("project", level): work in one project, judged by the viewer's level on it (the request's, plan's or task's own project).
# ("system", None): a control that is not about one project's work (the safety bar, the Fleet, repositories, machines, adapters).
# ("stop", None): a control that only makes the system safer (pause, drain, emergency stop): any device that holds the scope may use it.
# ("submit", None): starting new work; the request is the asker's own.
# ("clear_finished", None): clears the finished requests the caller may edit.
# ("plan_template", "approve"): a pre-approved plan template for an automation principal (FC-21.1); judged on the target of the request and on the target of the stored template (every member of a group).
# ("job", None): a job of an automation principal (FC-21.2); the scope job:submit, the plan template and the job's own principal are judged when it acts.
# ("own_layout", None): where a person put the nodes of a page (FC-22.2); it needs only that the signed-in principal is not blocked and may read the project, because the owner is always the principal itself.
# ("work_project", level): a conversation workspace (FC-30), judged by the member's role: edit = collaborator, approve = owner; the target is the work project id.
# ("instruction", level): a queued instruction, judged by the role in its project (the author may always withdraw their own); ("decision", level): a decision, judged by the role AND the authority of the action it would run;
# ("own_preference", None): the signed-in person's own setting.
# ("registry", None): a skill or tool-server connection and its assignments; the right is judged from the stored item, before and after the change (any operator for an installation-wide or key-naming item, plus edit on its project where it is limited to one; edit on the project for a project's own item with no key).
INTENT_ACCESS: dict[str, tuple[str, str | None]] = {
    "controller.pause": ("stop", None), "controller.drain": ("stop", None), "controller.emergency_stop": ("stop", None),
    "controller.resume": ("system", None), "controller.undrain": ("system", None), "controller.clear_emergency_stop": ("system", None),
    "repository.pause": ("system", None), "repository.resume": ("system", None), "runtime.acknowledge_failure": ("system", None),
    "runtime.declare_ended": ("admin", None),   # P9-01 B: an administrator declares a local agent run ended (its program was killed without recording proof); a live admin session, or the workstation
    "machine.abandon": ("system", None), "adapter.enable": ("system", None), "adapter.disable": ("system", None), "adapter.restart": ("system", None),
    "fleet.requalify": ("system", None), "fleet.activate_requalified": ("system", None), "fleet.requalify_cancel": ("system", None), "fleet.retry_activation": ("system", None),
    "fleet.change_time_limits": ("system", None),   # FC-QT-ADMIN QTA-b2a: a person raises the active Fleet's case time limits (a new Fleet version, activated at once)
    "fleet.release_hold": ("system", None),   # FC-43c1: a person lifts the hold on a model server, only after a fresh observation matches the active Fleet
    "fleet.prepare_change": ("system", None),   # FC-43e1: a person holds a model server before changing its model
    "machine.approve": ("system", None), "machine.refuse": ("system", None),   # Stage 18a (D-044): an administrator or an operator decides on a quarantined machine
    "docs.sync": ("system", None),   # FC-40.1c3: a signed-in person of an account loads the documents folder (the docs:write scope; shipped and other people's documents are judged inside the sync)
    "docs.add": ("system", None),   # FC-40.1d1: a signed-in person uploads one document (the docs:write scope; authorship and shipped documents are judged inside the upload)
    "docs.remove": ("system", None),   # FC-40.1d2: a signed-in person removes one document (the docs:write scope; its author or an administrator, judged inside the removal)
    "machine.service.restart": ("system", None),   # Stage 18c (D-046): an administrator or an operator asks for a declared model service on a remote machine to be restarted
    "jobs.assign": ("system", None), "jobs.qualify": ("system", None),   # Stage 17b.1: which models a job uses is a control for the whole system, an operator's
    "task.approve": ("project", "approve"), "task.finalize_candidate": ("project", "approve"), "task.reject": ("project", "review"), "task.retry": ("project", "edit"),
    "task.retry_with_directions": ("project", "edit"), "task.cancel": ("project", "edit"),
    "changeset.approve": ("changeset", "approve"), "changeset.reject": ("changeset", "review"),   # Stage 17b.3b (D-041): judged on EVERY member of the set
    # FC-22.3 (D-064): the dispatch hold (the same access as cancelling the task) and stopping every unfinished step of a set (the level a cancel needs, on EVERY member; a group grants nothing).
    "task.hold": ("project", "edit"), "task.release_hold": ("project", "edit"), "changeset.stop": ("changeset", "edit"),
    "plan.release_high_risk": ("admin", None),   # ECO-D-242: an administrator (a live admin session, or the workstation) lifts the hold on a high-risk plan a plan template confirmed; judged by IntentService.admin_refusal
    # FC-37.13d2b1 (D-143): writing the approved result of a step into the person's own folder, and putting that write back; both need the review level on the step and are a person's.
    "folder.write": ("project", "review"), "folder.restore": ("project", "review"),
    # FC-27.2 (D-077): a person starts an assessment step again after an error (the edit level, like retrying a task) or sets it aside with a reason (the approve level, like approving it); never automation.
    "assessments.retry": ("project", "edit"), "assessments.waive": ("project", "approve"),
    # FC-37.15e (D-165): a person asks the service to stop a run that is under way; the edit level, as for cancelling the task; never automation.  It cannot move a change forward: the stopped step ends FAILED.
    "assessments.stop": ("project", "edit"),
    "work.submit": ("submit", None), "work.confirm": ("project", "approve"), "work.discard": ("project", "edit"),
    "objective.run": ("submit", None), "objective.submit": ("submit", None),      # M12: the workstation's `run` and `objective submit` beside a running controller
    "request.switch_kind": ("project", "edit"), "request.cancel": ("project", "edit"), "request.direction": ("project", "edit"), "request.answer_agent": ("project", "edit"), "request.clear": ("project", "edit"),
    "request.restore": ("project", "edit"), "request.clear_finished": ("clear_finished", None),
    "request.allow_cloud": ("project", "edit"),   # F-065: also needs the right to grant cloud access (judged again when it is carried out)
    "request.plan_again": ("project", "edit"),   # AK5: plans a request again after it failed for lack of a planner; changes no cloud choice
    "request.revoke_cloud": ("project", "edit"),   # FC-29: stopping cloud use for one request needs the edit level on it (the cloud ledger judges it again)
    "publication.approve_local": ("project", "approve"), "publication.attest": ("project", "approve"), "publication.verify": ("project", "approve"),
    "share.grant": ("share", None), "share.revoke": ("share", None),
    "project.add": ("project_add", None),   # PX-1h-2b-ii: an operator or admin account on a session adds an existing checkout inside an approved location (project_add.principal_refusal)
    # Stage 17a.2: the admin page.  Starting a session needs an administrator's full device; every other admin change needs the live session (see IntentService.admin_refusal).
    "admin.session.start": ("admin_session", None), "admin.session.end": ("admin", None),
    "environment.draft": ("admin", None), "environment.edit": ("admin", None), "environment.confirm": ("admin", None), "settings.import": ("admin", None), "environment.execute": ("admin", None), "environment.advance": ("admin", None), "environment.withdraw": ("admin", None),   # FC-PX-9 W1: an administrator drafts and edits an environment from registered repository ids (a live admin session; nothing is stored)
    **{name: ("admin", None) for name in (
        "admin.account.create", "admin.account.rename", "admin.account.set_role", "admin.account.disable", "admin.account.enable", "admin.account.remove",
        "admin.token.issue", "admin.token.revoke", "admin.token.reissue", "admin.device.set_access", "admin.device.attach", "admin.device.detach",
        "admin.signin.block", "admin.emergency.acknowledge", "admin.cloud.set_connections", "admin.cloud.set_lock", "admin.cloud.set_new_projects_default",
        "admin.signin.set_oidc", "admin.signin.test_oidc", "admin.signin.disable_oidc", "admin.models.add", "admin.models.change", "admin.models.remove", "admin.models.test",
        "admin.account.issue_setup_code", "admin.account.reset_password", "admin.account.end_sessions", "admin.signin_session.end", "admin.keys.add", "admin.keys.rotate", "admin.keys.remove",
        # Stage 17b.3a (D-041): repository groups, policies and limits
        "admin.groups.create", "admin.groups.rename", "admin.groups.delete", "admin.groups.add_members", "admin.groups.remove_members", "admin.groups.share", "admin.groups.unshare",
        "admin.groups.cloud", "admin.policy.set_flag", "admin.policy.set_allowlist", "admin.policy.set_limit", "admin.policy.set_retry", "admin.policy.create_profile",
        "admin.policy.delete_profile", "admin.repos.set_profile", "admin.repos.add", "admin.limits.set_pool", "admin.limits.remove_pool",
        "admin.policy.set_profile_option", "admin.policy.set_operating_option", "admin.policy.create_review_policy", "admin.policy.delete_review_policy", "admin.policy.set_review_rule", "admin.policy.set_check", "admin.policy.set_gate",
        # Stage 18a (D-037, D-043): enrollment codes, revoking a machine, and abandoning a lost machine's work
        "admin.machines.create_code", "admin.machines.revoke_code", "admin.machines.revoke", "admin.machines.abandon", "admin.machines.release_retained_folder", "admin.machines.forget_projects", "admin.machines.set_process_group_optin", "admin.machines.revoke_process_group_optin", "admin.machines.clear_skills_flag", "admin.machines.remove_folder_copy", "admin.machines.write_off_folder_copy", "admin.machines.clear_folders_flag", "admin.certificates.renew", "admin.certificates.replace",
        # FC-49r4c r4c5 (R12): a model server's telemetry source, from the Admin page
        "admin.endpoints.telemetry",
        # R22-ADD-ROLES-ADMIN: add roles to a model server and qualify the new Fleet version; a person with an administrator account and a live session only
        "admin.endpoints.add_roles", "admin.fleet.qualify_version",
        # picture input on or off for one model server; a person with an administrator account and a live session only
        "admin.endpoints.pictures",
        # FC-NOFILE NF3c: a controller setting, changed from the Admin page's Settings card with the setup command's plan and apply
        "admin.settings.set",
        # FC-ADMIN-NETSTMT: the inference network policy's plain-HTTP statement and switch, from the Admin page's Model server network card
        "admin.network.set",
        # FC-PX-7 W1: the command line's `runners clean` and `work-projects backfill-group-links`, with the dry run as the preview
        "admin.runners.clean", "admin.work_projects.backfill_group_links", "admin.project_adds.acknowledge_notice",   # PX1h-2c
        # FC-AGENT-CONFIG-UI (11r, FC-34.1, D-089): which agent configuration a project or task type uses, and rolling one back; the command line's plan and change; registering one (POSTM2-P12-08b, ECO-D-073)
        "admin.agent_setup.select", "admin.agent_setup.rollback", "admin.agent_setup.register", "admin.agent_setup.switch",
        # FC-QUAL-FAST QF-6c: the unattended-renewal setting; an administrator session only (never the fleet:requalify permission)
        "admin.qualification.set_unattended_renewal",
        # PX-11 W3 (D5 r1, D6): the two global worker project-cache settings; an administrator session only
        "admin.workers.set_cache_setting")},
    # FC-20.2 and FC-20.3 (D-051, D-052, ECO-D-006), amended by FC-25.2 (D-086): the skill and tool-server registry and its assignments.  Judged from the STORED entry before and after the change (see
    # IntentService._registry_refusal): an item that is installation-wide (deployment), or a connection that names a stored key, is any operator's (an active account of role operator or admin); an item limited
    # to one project is managed by whoever may edit it.  Stored keys, assessments, the enable override and a tool server's command stay with administrators.
    **{f"{group}.{verb}": ("registry", None) for group in ("skills", "mcp") for verb in ("add", "change", "remove", "assign", "unassign")},
    "skills.approve_command": ("registry", None),   # FC-23.1, FC-25.2: any operator; over the network only with a fresh single-use step-up proof (IntentService._registry_execute, step_up.py); at the workstation without one
    "skills.revoke_command": ("registry", None),    # FC-23.1, FC-25.2: any operator, over the network too, with no proof: revoking only narrows
    "skills.adopt_variant": ("registry", None),     # FC-24: the rights of the skill (any operator for an installation-wide one, edit on its project for a project-limited one) and at least approve on the task's project (IntentService._registry_refusal); a person only
    "skills.revoke_variant": ("registry", None),    # FC-24: revoking only narrows, so the rights of the skill are enough
    "skills.adopt_candidate": ("registry", None),   # FC-25: the rights of a project-limited skill (edit on the task's project) and at least approve on that project (IntentService._registry_refusal); a person only
    "skills.add_starter": ("registry", None),   # FC-45: an administrator's, whoever it is for (IntentService._registry_refusal); turning on a starter skill the product ships: one entry and one allow assignment, in one settings write
    "skills.validate": ("registry", None),      # FC-20.5a: checking a skill has the rights of changing it (it keeps a verdict, which is operational evidence)
    **{f"assessments.{verb}": ("registry", None) for verb in ("add", "change", "remove", "probe")},   # FC-27.1: the security-assessment connections: always an administrator's (an entry names a stored key), a person only; the probe is read-only and keeps an audit row
    "mcp.probe": ("registry", None),            # FC-20.5b: probing a connection has the rights of changing it (a connection that names a stored key is any operator's, with edit on its project where it is limited to one); it keeps a health row, which is evidence
    # FC-21.1 (D-059): a pre-approved plan template for an automation principal.  Judged from the request's target and the STORED template's target (see IntentService._plan_template_refusal): the approve
    # level on the repository, or on every member of a group; a template is a grant of authority, so the level is approve for both the set and the revoke.
    "plan_template.set": ("plan_template", "approve"), "plan_template.revoke": ("plan_template", "approve"),
    # FC-21.2 (D-060): the jobs of an automation principal.  Judged by the plan template at the moment they act (IntentService._x_job_submit), and by the job's own principal for a cancel.
    "job.submit": ("job", None), "job.cancel": ("job", None),
    # FC-22.2 (D-063): a person's saved arrangement of the Agent Map.  Presentation only; the owner is always worked out from who is signed in (IntentService._layout_owner).
    "ui.layout.save": ("own_layout", None), "ui.layout.reset": ("own_layout", None),
    # FC-30 (D-085): a work project is judged by the member's role in it (read < edit < approve = viewer < collaborator < owner), never by a repository level; a person who is not a member (or an unknown
    # project) gets the same "not found".  What reaches a repository is judged by the repository rules as well (see work_project_standing).
    "work_project.rename": ("work_project", "approve"), "work_project.member_set": ("work_project", "approve"), "work_project.member_remove": ("work_project", "approve"),
    "work_project.repository_link": ("work_project", "edit"), "work_project.repository_unlink": ("work_project", "edit"),
    # FC-31.2 (D-090): pause and resume a whole work project (collaborator); end it and continue it (owner).  "Work project", never "project": a project in this table is a repository.
    "work_project.pause": ("work_project", "edit"), "work_project.resume": ("work_project", "edit"), "work_project.end": ("work_project", "approve"), "work_project.continue": ("work_project", "approve"),
    # FC-32.1a (D-092): archive, unarchive, delete and recover a work project (owner).
    "work_project.archive": ("work_project", "approve"), "work_project.unarchive": ("work_project", "approve"), "work_project.delete": ("work_project", "approve"), "work_project.recover": ("work_project", "approve"),
    # FC-32.2: asking for a read-only directory (collaborator, the edit level; the path is checked before anything is created) and revoking one (owner, an administrator or the workstation).  Allowing one is the owner's answer to
    # the directory_access decision (IntentService._decision_refusal).
    "work_project.directory_request": ("work_project", "edit"), "work_project.directory_revoke": ("work_project", "approve"), "work_project.directory_copy_write_off": ("work_project", "approve"),
    # FC-30 slice B: queued instructions (collaborator to queue; the author or the owner withdraws), answering a decision (collaborator, and the authority the chosen action needs today) and the person's own preference.
    "project.instruction.queue": ("work_project", "edit"), "project.instruction.withdraw": ("instruction", "edit"), "decision.answer": ("decision", "edit"), "preference.set": ("own_preference", None),
    # Stage 17a.3: a repository's cloud access.  Judged per repository named (see IntentService._cloud_access_refusal): an administrator, the workstation, or the approve level.
    "cloud.grant": ("cloud_access", None), "cloud.revoke": ("cloud_access", None),
    # Stage 17a.4: a person's own account.  Any signed-in person of an active account (see IntentService._authorize); the password or code in the request proves it is the person.
    **{name: ("self", None) for name in ("account.password.change", "account.authenticator.begin", "account.authenticator.confirm", "account.authenticator.disable",
                                          "account.session.end", "account.sessions.end_others")},
}
