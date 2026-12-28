"""One decision for the set (Stage 17b.3b, D-041, D-042).

Work across a group's repositories is planned as one set: a plan for each member that needs work.  Each step runs in its own repository and ends at the usual human decision; the
person then sees every repository's change side by side and approves or rejects them **together**, so changes that only work together never land apart.

State is **derived, never stored**: the steps' own records decide it, and a recovery after a restart derives the same answer.

``COLLECTING``  some step has not yet reached its decision (it is queued, running, being checked or reviewed);
``READY``       every step waits for a person, or finished with no change (and at least one waits): the set can be decided;
``APPROVED``    a person approved the set and nothing changed since (or its steps moved on into integration after the approval);
``REJECTED``    a person rejected the set and its steps are being redone: a new round started;
``BLOCKED``     a step failed, was cancelled, was refused by policy, or stopped: the set cannot be approved until the person retries or cancels that step, or rejects the set;
``CANCELLED``   every step was cancelled;
``COMPLETE``    every step finished with no change, so there is nothing to decide.

``set_digest`` covers, for every step, its task, its attempt, its candidate commit and its state, the members' plan versions and the round.  A decision is bound to the digest the
person reviewed: if anything changed since, the decision is refused and the person looks again.

Authority (D-041, D-042): asking for group work never gives approve access.  Approving needs approve access on EVERY member, rejecting needs review access on every member, a person
only for an approval, and the request's own asker gets nothing extra.  A member added to the group later is not part of the set, and gains nothing.

The decision and its effects are one transaction.  Approving in SHADOW mode records the approval of every step that waits (the same audit record a single step's approval writes, so
every view that shows an approval works unchanged) and merges nothing; outside SHADOW mode every step must pass the policy's merge permissions or the whole set is refused.  Rejecting
sends every step that changed files back for another attempt with the person's directions (a step out of attempts stays stopped and offers a corrected plan).
"""
from __future__ import annotations

import hashlib
import json
import logging
from typing import Any, Callable, Mapping

from . import __version__, attempt_binding, dependency_state, request_authority, task_names
from . import operator_commands as oc
from .errors import ConductorError
from .evidence import bounded_redacted
from .states import TaskState

LOG = logging.getLogger("forgecommand")

COLLECTING, READY, APPROVED, REJECTED, BLOCKED, CANCELLED, COMPLETE = "COLLECTING", "READY", "APPROVED", "REJECTED", "BLOCKED", "CANCELLED", "COMPLETE"
STATES = (COLLECTING, READY, APPROVED, REJECTED, BLOCKED, CANCELLED, COMPLETE)
_BLOCKED_STATES = frozenset({"FAILED", "CANCEL_REQUESTED", "POLICY_BLOCKED", "STALLED", "BLOCKED", "BLOCKED_REMOTE_CONNECTIVITY", "REMOTE_DIVERGENCE"})
_MOVED_ON = frozenset({"READY_FOR_INTEGRATION", "AUTOMATED_REVIEW", "INTEGRATING", "ACCEPTED", "READY_FOR_MANUAL_PUBLICATION"})
_NOT_RUNNING = frozenset({"QUEUED", "REWORK", "CANCELED", "FAILED", "ACCEPTED"})   # (a step in one of these is not running on any change; it starts again from the current ones)
_REVIEW = dependency_state.REVIEW_STATES
SET_ID_PATTERN = r"set-[0-9a-f]{16}"
_ENDED = frozenset({"ACCEPTED", "READY_FOR_MANUAL_PUBLICATION", "FAILED", "CANCELED"})      # (a step in one of these has nothing left to stop)
MAX_STEPS = 64

STATE_WORDS = {
    COLLECTING: "Collecting: some steps are not ready for your decision yet",
    READY: "Ready: approve or reject the whole set",
    APPROVED: "Approved: every repository's change was approved together",
    REJECTED: "Sent back: every step that changed files is being redone",
    BLOCKED: "Blocked: a step needs you before the set can be decided",
    CANCELLED: "Canceled: every step was canceled",
    COMPLETE: "Complete: nothing changed, so there is nothing to decide",
}


def _text(value: Any, limit: int = 160) -> str:
    return " ".join(str(bounded_redacted(str(value if value is not None else ""), maximum_string=limit)).split())


def set_id_for_request(connection: Any, request_id: str) -> str | None:
    row = connection.execute("SELECT set_id FROM work_sets WHERE request_id=?", (request_id,)).fetchone()
    return None if row is None else str(row[0])


def set_row(connection: Any, set_id: str) -> dict[str, Any] | None:
    row = connection.execute("SELECT set_id,request_id,group_id,group_created_event,members_json,planner_cloud,created_at,created_by FROM work_sets WHERE set_id=?", (set_id,)).fetchone()
    if row is None:
        return None
    try:
        snapshot = json.loads(row["members_json"])
    except (TypeError, ValueError):
        snapshot = []
    return {"set_id": str(row["set_id"]), "request_id": str(row["request_id"]), "group_id": str(row["group_id"]), "group_created_event": int(row["group_created_event"]),
            "snapshot": [dict(item) for item in snapshot if isinstance(item, dict)], "planner_cloud": bool(row["planner_cloud"]), "created_at": str(row["created_at"]),
            "created_by": str(row["created_by"])}


def snapshot_members(row: Mapping[str, Any]) -> list[str]:
    return sorted(str(item["repository_id"]) for item in row["snapshot"] if item.get("repository_id"))


def current_plans(connection: Any, set_id: str) -> list[dict[str, Any]]:
    """The plan in force for each member that has one (its newest version), in repository order."""
    rows = connection.execute(
        "SELECT m.repository_id,m.version,m.objective_plan_id,m.base_sha FROM work_set_members m WHERE m.set_id=? AND m.version=("
        "SELECT MAX(x.version) FROM work_set_members x WHERE x.set_id=m.set_id AND x.repository_id=m.repository_id) ORDER BY m.repository_id", (set_id,)).fetchall()
    return [{"repository_id": str(row[0]), "version": int(row[1]), "plan_id": str(row[2]), "base_sha": str(row[3])} for row in rows]


def plan_ids(connection: Any, set_id: str) -> list[str]:
    return [item["plan_id"] for item in current_plans(connection, set_id)]


def attempt_limit_reader(controller: Any) -> Callable[[Any, str, int], int]:
    """The attempt limit a step really has: the effective policy of its repository (as dispatch applies it), else the number stored with the task."""
    def read(connection: Any, repository_id: str, stored: int) -> int:
        try:
            return int(controller._compose_repository_policy(connection, repository_id).limit("attempt_limit", stored))
        except Exception:  # noqa: BLE001 - a policy that cannot be read leaves the stored number
            return stored
    return read


def _approved_for(connection: Any, task_id: str, set_id: str, round_number: int, attempt_id: str | None) -> bool:
    """True when a person's approval of exactly this attempt of this step was recorded by a decision on this set in this round."""
    if attempt_id is None:
        return False
    for row in connection.execute("SELECT details_json FROM audit_events WHERE task_id=? AND event_type='TASK_APPROVED' ORDER BY audit_id DESC LIMIT 8", (task_id,)).fetchall():
        try:
            details = json.loads(row[0])
        except (TypeError, ValueError):
            continue
        if isinstance(details, dict) and details.get("set_id") == set_id and details.get("round") == round_number and details.get("attempt_id") == attempt_id:
            return True
    return False


def _stale_base(connection: Any, task_id: str, state: str) -> str | None:
    """Plain words when a step that is running (or done) was built on the change of an earlier step that has since been replaced or sent back, else ``None``."""
    if state in _NOT_RUNNING:
        return None
    for item in dependency_state.built_on(connection, task_id):
        row = connection.execute("SELECT state FROM tasks WHERE task_id=?", (item["task_id"],)).fetchone()
        if row is None or str(row[0]) == "ACCEPTED":
            continue
        if str(row[0]) not in _REVIEW or dependency_state.candidate_commit(connection, item["task_id"]) != item["commit"]:
            return f"it was built on the change of '{item['title'] or item['task_id']}', which has since been sent back or replaced"
    return None


def membership_problems(connection: Any, row: Mapping[str, Any], registered_now: Any = None) -> dict[str, str]:
    """The snapshot members that can no longer take part: no longer registered, taken out of the group, or the group was deleted and made again (D-041).  Read fresh."""
    from .groups import fold_events
    events = connection.execute("SELECT event_id,group_id,event_type,repository_id,label,occurred_at,actor FROM repository_group_events ORDER BY event_id").fetchall()
    registered = {str(item[0]) for item in connection.execute("SELECT repository_id FROM repositories").fetchall()}
    if registered_now is not None:
        registered &= {str(item) for item in registered_now}   # (the controller's own registry is what starts work, so a repository it no longer lists cannot take part)
    found = fold_events(events).get(str(row["group_id"]))
    created = connection.execute("SELECT MAX(event_id) FROM repository_group_events WHERE group_id=? AND event_type='CREATED'", (row["group_id"],)).fetchone()[0]
    same_group = found is not None and int(created or 0) == int(row["group_created_event"])
    problems: dict[str, str] = {}
    for repository in snapshot_members(row):
        if repository not in registered:
            problems[repository] = f"{repository} is no longer registered with this controller"
        elif not same_group or repository not in found["members"]:
            problems[repository] = f"{repository} is no longer part of the group {row['group_id']} this work was planned for"
    return problems


def steps_of(connection: Any, set_id: str, *, round_number: int = 1, limit_of: Callable[[Any, str, int], int] | None = None,
             lost: Mapping[str, str] | None = None) -> list[dict[str, Any]]:
    """The steps of the plans in force: each with its state, attempt, candidate commit, whether a person's approval is recorded for it and why it cannot go on, if it cannot."""
    from . import operator_state
    steps: list[dict[str, Any]] = []
    for member in current_plans(connection, set_id):
        rows = connection.execute(
            "SELECT t.task_id,t.state,t.objective,t.display_name,t.current_attempt,t.attempt_limit,pn.node_id,pn.position FROM plan_nodes pn JOIN tasks t ON t.task_id=pn.task_id "
            "WHERE pn.plan_id=? ORDER BY pn.position,pn.node_id LIMIT ?", (member["plan_id"], MAX_STEPS)).fetchall()
        for row in rows:
            task_id = str(row["task_id"])
            attempt = connection.execute("SELECT attempt_id FROM attempts WHERE task_id=? ORDER BY attempt_number DESC LIMIT 1", (task_id,)).fetchone()
            attempt_id = None if attempt is None else str(attempt[0])
            state = str(row["state"])
            stored = int(row["attempt_limit"] or 0)
            steps.append({"task_id": task_id, "repository_id": member["repository_id"], "version": member["version"], "node_id": str(row["node_id"]),
                          "title": _text(task_names.fallback_name(row["display_name"], row["objective"])), "state": state, "attempt": int(row["current_attempt"] or 0),
                          "attempts_allowed": limit_of(connection, member["repository_id"], stored) if limit_of is not None else stored,
                          "attempt_id": attempt_id, "candidate": dependency_state.candidate_commit(connection, task_id),
                          "approved": state in _REVIEW and operator_state.approval_record(connection, task_id) is not None,
                          "approved_attempt": _approved_for(connection, task_id, set_id, round_number, attempt_id),
                          "stale": _stale_base(connection, task_id, state),
                          "lost": (lost or {}).get(member["repository_id"]) if state not in {"ACCEPTED", "CANCELED"} else None})
    return steps


def decisions_of(connection: Any, set_id: str) -> list[dict[str, Any]]:
    rows = connection.execute("SELECT decision_id,round,decision,set_digest,rollout_mode,actor,reason,occurred_at FROM change_set_decisions WHERE set_id=? ORDER BY decision_id", (set_id,)).fetchall()
    return [{"decision_id": int(row[0]), "round": int(row[1]), "decision": str(row[2]), "set_digest": str(row[3]), "rollout_mode": str(row[4]), "actor": str(row[5]),
             "reason": str(row[6]), "occurred_at": str(row[7])} for row in rows]


def digest_of(set_id: str, round_number: int, plans: list[dict[str, Any]], steps: list[dict[str, Any]]) -> str:
    body = {"set_id": set_id, "round": round_number, "plans": [[item["repository_id"], item["version"], item["plan_id"]] for item in plans],
            "steps": sorted([step["task_id"], step["attempt_id"], step["candidate"], step["state"]] for step in steps)}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _blocked(step: Mapping[str, Any]) -> bool:
    return bool(step.get("lost")) or step["state"] in _BLOCKED_STATES or (step["state"] == "REWORK" and step["attempt"] >= step["attempts_allowed"])


def derive(connection: Any, set_id: str, *, controller: Any = None, registered: Any = None) -> dict[str, Any]:
    """The state of a set, its steps and its digest, from the controller's records only.  Raises ``ConductorError`` for a set that does not exist."""
    row = set_row(connection, set_id)
    if row is None:
        raise ConductorError(f"The set of work {set_id} is not known.")
    plans = current_plans(connection, set_id)
    decisions = decisions_of(connection, set_id)
    round_number = 1 + sum(1 for item in decisions if item["decision"] == "REJECTED")
    steps = steps_of(connection, set_id, round_number=round_number, limit_of=None if controller is None else attempt_limit_reader(controller),
                     lost=membership_problems(connection, row, registered if registered is not None else None if controller is None else controller.registry.repositories))
    digest = digest_of(set_id, round_number, plans, steps)
    this_round = [item for item in decisions if item["round"] == round_number]
    approval = next((item for item in reversed(this_round) if item["decision"] == "APPROVED"), None)
    blocked = [step for step in steps if _blocked(step)]
    waiting = [step for step in steps if step["state"] in _REVIEW]
    no_change = [step for step in steps if step["state"] == "ACCEPTED"]
    stale = [step for step in steps if step["stale"]]
    # An approval carries on after the steps moved into integration (their digest changed) only while every step that was not simply accepted with no change still has the person's
    # approval of its current attempt: a member planned again after the approval is a new state and needs its own decision.
    carried = (approval is not None and all(step["state"] in _MOVED_ON | _REVIEW for step in steps) and any(step["state"] in _MOVED_ON for step in steps)
               and all(step["approved_attempt"] for step in steps if step["state"] != "ACCEPTED"))
    if not steps:
        state = BLOCKED
    elif all(step["state"] == "CANCELED" for step in steps):
        state = CANCELLED
    elif blocked or any(step["state"] == "CANCELED" for step in steps):
        state = BLOCKED
    elif approval is not None and (approval["set_digest"] == digest or carried):
        state = APPROVED
    elif len(waiting) + len(no_change) == len(steps) and not stale:
        state = READY if waiting else COMPLETE
    elif round_number > 1 and not this_round and not waiting:
        state = REJECTED
    else:
        state = COLLECTING
    stuck = [step for step in steps if _blocked(step) or step["state"] == "CANCELED"]
    return {**row, "state": state, "state_words": STATE_WORDS[state], "round": round_number, "set_digest": digest, "plans": plans, "steps": steps, "decisions": decisions,
            "waiting": [step["task_id"] for step in waiting], "blocked_steps": stuck, "stale_steps": stale, "rollout_mode": None}


def words_for(view: Mapping[str, Any], rollout_mode: str) -> str:
    """The plain-English line under the set's state: what is true now and what the person can do."""
    state = view["state"]
    steps = view["steps"]
    waiting = len(view["waiting"])
    if state == READY:
        return (f"All {len(steps)} step(s) in {len(view['plans'])} repositor{'y' if len(view['plans']) == 1 else 'ies'} are ready. Approving records your approval of every one of them together"
                + (": ForgeCommand is in SHADOW mode, so nothing is merged and each repository's branch stays for you to take. " if rollout_mode == "SHADOW" else ". ")
                + "Rejecting sends every step that changed files back for another attempt with your directions.")
    if state == COLLECTING:
        stale = view.get("stale_steps") or []
        if stale:
            first = stale[0]
            return (f"A step cannot be decided yet: '{first['title'] or first['task_id']}' in {first['repository_id']} was run on a change that has since been sent back or replaced "
                    f"({first['stale']}). It has to be done again. When it waits for your decision, reject the set to send it back with the others "
                    f"(`forgecommand changeset reject {view['set_id']} --directions \"...\"`), or cancel it with `forgecommand task cancel {first['task_id']} {oc.reason_argument('cancel')}`.")
        return (f"{waiting} of {len(steps)} step(s) are ready for your decision. The others are still being worked on or checked. "
                "Nothing can be decided until every step is ready, because the changes are decided together.")
    if state == APPROVED:
        return ("You approved the whole set. In SHADOW mode the approvals are recorded and nothing was merged: take each repository's branch yourself (the commands are on the review page)."
                if rollout_mode == "SHADOW" else "You approved the whole set; its steps move on to integration together.")
    if state == REJECTED:
        return f"You rejected the set (round {view['round'] - 1}). Every step that changed files was sent back for another attempt with your directions; the set is ready again when they have all finished."
    if state == BLOCKED:
        first = view["blocked_steps"][0] if view["blocked_steps"] else None
        if first is None:
            return ("This set has no step to decide, which should not happen. Nothing was changed. Check `forgecommand status`, and ask for the work again if the request has no steps.")
        if first.get("lost"):
            return (f"A step cannot go on: {first['lost']}, so the set cannot be approved ({first['title'] or first['task_id']} in {first['repository_id']}). "
                    f"Cancel it with `forgecommand task cancel {first['task_id']} {oc.reason_argument('cancel')}`, or ask an administrator to put the repository back in the group, then check `forgecommand changeset show {view['set_id']}`. "
                    "Nothing lands until the whole set is approved.")
        which = f" ({first['title'] or first['task_id']} in {first['repository_id']}: {first['state'].replace('_', ' ').lower()})"
        return (f"A step has stopped{which}, so the set cannot be approved. Open it with `forgecommand task show {first['task_id']}` to retry it, plan it again with directions "
                f"(`forgecommand task retry-with-directions {first['task_id']} --directions \"...\"`) or cancel it; or reject the set to send the other steps back "
                f"(`forgecommand changeset reject {view['set_id']} --directions \"...\"`). Nothing lands until the whole set is approved.")
    if state == CANCELLED:
        return "Every step was canceled. Their work is kept; nothing was merged."
    return "Every step finished with no change to any repository, so there is nothing to approve."


class ChangeSets:
    """Reading and deciding sets of work.  ``controller_provider`` is called lazily; ``requests_provider`` gives the request files (who asked)."""

    def __init__(self, *, controller_provider: Callable[[], Any], requests_provider: Callable[[], Any] | None = None) -> None:
        self._controller_provider = controller_provider
        self._requests_provider = requests_provider

    # ---- reading
    def _controller(self) -> Any:
        return self._controller_provider()

    def resolve(self, reference: str) -> str:
        """The set id for a set id or a request id (a request that has no set is refused plainly)."""
        text = str(reference or "").strip()
        controller = self._controller()
        with controller.db.transaction(immediate=False) as connection:
            if set_row(connection, text) is not None:
                return text
            found = set_id_for_request(connection, text)
        if found is None:
            raise ConductorError(f"{text[:80]!r} is not a set of work across a group. Work across a group's repositories has a set id that looks like set-0123456789abcdef; "
                                 "`forgecommand attention` and the Work page show the set that waits for you.")
        return found

    def _viewer_can_read(self, viewer: Any, row: Mapping[str, Any]) -> bool:
        if viewer is None:
            return True
        asker = None
        try:
            if self._requests_provider is not None:
                asker = str(self._requests_provider()._load(row["request_id"]).get("principal_id") or "")
        except ConductorError:
            asker = None
        return bool(viewer.can_read(request_authority.GroupProject(tuple(snapshot_members(row))), asker))

    def facts(self, set_id: str) -> dict[str, Any]:
        """What a decision on the set is bound to: the state and the digest."""
        try:
            controller = self._controller()
            with controller.db.transaction(immediate=False) as connection:
                view = derive(connection, set_id, controller=controller)
        except ConductorError:
            return {"set_id": set_id, "state": None, "set_digest": None, "round": None}
        return {"set_id": set_id, "state": view["state"], "set_digest": view["set_digest"], "round": view["round"]}

    def stop_facts(self, set_id: str) -> dict[str, Any]:
        """What "Stop the set" is bound to (FC-22.3, D-064): the set's state and every step that has not ended, each with its repository, state and current attempt id.  The preview shows
        exactly this list before the person confirms, and a step that moved on since makes the confirmation stale (412)."""
        try:
            controller = self._controller()
            with controller.db.transaction(immediate=False) as connection:
                view = derive(connection, set_id, controller=controller)
                steps = [{"task_id": step["task_id"], "repository_id": step["repository_id"], "state": step["state"],
                          "current_attempt_id": attempt_binding.current_attempt_id(connection, step["task_id"])} for step in view["steps"] if step["state"] not in _ENDED]
        except ConductorError:
            return {"set_id": set_id, "state": None, "steps": []}
        return {"set_id": set_id, "state": view["state"], "steps": steps}

    def show(self, reference: str, *, viewer: Any = None) -> dict[str, Any]:
        """The set for a person: its state in words, each repository's steps side by side, the decisions so far and what they may do now."""
        controller = self._controller()
        try:
            set_id = self.resolve(reference)
            with controller.db.transaction(immediate=False) as connection:
                view = derive(connection, set_id, controller=controller)
        except ConductorError:
            if viewer is not None:
                raise ConductorError(request_authority.not_shared("set of work")) from None   # (a set that does not exist and one that is not shared read the same)
            raise
        if not self._viewer_can_read(viewer, view):
            raise ConductorError(request_authority.not_shared("set of work"))
        mode = str(controller.settings.rollout_mode)
        members = []
        for member in view["snapshot"]:
            repository = str(member["repository_id"])
            plan = next((item for item in view["plans"] if item["repository_id"] == repository), None)
            members.append({"repository_id": repository, "version": None if plan is None else plan["version"], "plan_id": None if plan is None else plan["plan_id"],
                            "steps": [step for step in view["steps"] if step["repository_id"] == repository]})
        group = request_authority.GroupProject(tuple(snapshot_members(view)))
        can = {"approve": False, "reject": False}
        if viewer is not None:
            can = {"approve": viewer.level(group, None) >= request_authority.APPROVE and view["state"] == READY and getattr(viewer, "is_human", True),
                   "reject": viewer.level(group, None) >= request_authority.REVIEW and self._can_reject(view)}
        else:
            can = {"approve": view["state"] == READY, "reject": self._can_reject(view)}
        return {"schema_version": "1.0", "set_id": set_id, "request_id": view["request_id"], "group_id": view["group_id"], "state": view["state"], "state_label": view["state_words"],
                "words": words_for(view, mode), "round": view["round"], "set_digest": view["set_digest"], "rollout_mode": mode, "members": members,
                "decisions": [{key: item[key] for key in ("round", "decision", "rollout_mode", "actor", "occurred_at")} | {"reason": _text(item["reason"], 300)} for item in view["decisions"]],
                "waiting": view["waiting"], "blocked": [{"task_id": step["task_id"], "repository_id": step["repository_id"], "title": step["title"], "state": step["state"]}
                                                       for step in view["blocked_steps"]],
                "can": can, "planner_cloud": view["planner_cloud"], "created_at": view["created_at"]}

    @staticmethod
    def _can_reject(view: Mapping[str, Any]) -> bool:
        """A set can be sent back when it is ready, blocked or approved, and also when it is still collecting but a step that was run on a replaced change now waits (it has to be redone)."""
        if view["state"] in {READY, BLOCKED, APPROVED}:
            return True
        return view["state"] == COLLECTING and any(step["state"] in _REVIEW for step in view.get("stale_steps") or [])

    # ---- deciding
    def _require(self, reference_row: Mapping[str, Any], principal_id: str, is_local: bool, human: bool, level: str) -> Any:
        """The level needed on EVERY member of the snapshot; asking for the work, or being its asker, adds nothing (D-041)."""
        if self._requests_provider is None:
            raise ConductorError("The controller cannot judge who may decide this set, so nothing was decided.")
        authority = self._requests_provider().authority()
        viewer = authority.viewer(principal_id, is_local=is_local, is_human=human)
        group = request_authority.GroupProject(tuple(snapshot_members(reference_row)))
        if viewer.level(group, None) >= request_authority.LEVEL_RANK[level]:
            return viewer
        if not viewer.blocked and not viewer.can_read(group, None) and viewer.account is not None:
            raise ConductorError(request_authority.not_shared("set of work"))
        raise ConductorError(request_authority.group_refusal(viewer, what="set of work", level=level, members=list(group.members)))

    def _audit(self, connection: Any, actor: str, event_type: str, reason: str, **details: Any) -> None:
        controller = self._controller()
        controller.db.audit(connection, actor=actor, event_type=event_type, reason=reason[:300], controller_version=__version__, policy_version=controller.policy.version, details=details)

    def approve(self, principal_id: str, is_local: bool, reference: str, digest: str, *, human: bool, actor: str, reason: str | None = None, with_direction: bool = False, guard: Any = None) -> dict[str, Any]:
        """Approve every repository's change together, in one transaction (D-041).

        Needs approve access on every member (the asker's own request does not count) and a person; the digest must still be the one the person reviewed.  In SHADOW mode the
        approval of each waiting step is recorded exactly as a single step's approval is and nothing merges; outside SHADOW mode every step must pass the policy's merge permissions,
        and one refusal refuses the whole set."""
        if not human:
            raise ConductorError("Approving a set of changes is a person's decision. Automation and services cannot do it. Ask from a person's device, or from the workstation.")
        controller = self._controller()
        set_id = self._resolve_for(reference, is_local)
        note = _text(reason or "Approved the whole set after reviewing every repository's change", 300)
        with controller.db.transaction() as connection:
            row = set_row(connection, set_id)
            self._require(row, principal_id, is_local, human, "approve")   # (judged inside the same transaction as the decision: what is checked is what is decided)
            view = derive(connection, set_id, controller=controller)
            if view["set_digest"] != digest:
                raise ConductorError("The set changed after you looked at it, so nothing was approved. "
                                     f"Run `forgecommand changeset show {set_id}` (or reload the page), read it again and decide on what is there now.")
            if view["state"] == APPROVED:
                return {"set_id": set_id, "state": APPROVED, "round": view["round"], "approved_steps": [], "already_approved": True}
            if view["state"] != READY:
                raise ConductorError(self._cannot("approve", view))
            if guard is not None:      # (FC-33.2: judged under the write lock, before any step's approval is written)
                guard(connection)
            mode = str(controller.settings.rollout_mode)
            moved: list[str] = []
            for step in view["steps"]:
                if step["state"] in _REVIEW:
                    controller._apply_approval(connection, step["task_id"], actor=actor, reason=note,
                                               extra={"set_id": set_id, "round": view["round"], "set_digest": digest, "attempt_id": step["attempt_id"], **({"with_direction": True} if with_direction else {})})
                    moved.append(step["task_id"])
            connection.execute("INSERT INTO change_set_decisions(set_id,round,decision,set_digest,rollout_mode,actor,reason,occurred_at) VALUES(?,?,?,?,?,?,?,?)",
                               (set_id, view["round"], "APPROVED", digest, mode, actor[:128], note, _now(controller)))
            self._audit(connection, actor, "CHANGE_SET_APPROVED", "a person approved the whole set of changes", set_id=set_id, request_id=view["request_id"], group_id=view["group_id"],
                        round=view["round"], set_digest=digest, rollout_mode=mode, steps=moved, repositories=sorted({step["repository_id"] for step in view["steps"]}))
        return {"set_id": set_id, "state": APPROVED, "round": view["round"], "approved_steps": moved, "already_approved": False, "rollout_mode": str(controller.settings.rollout_mode)}

    def stop(self, principal_id: str, is_local: bool, reference: str, *, human: bool, actor: str, reason: str | None = None, actor_name: str | None = None) -> dict[str, Any]:
        """Stop every step of the set that has not ended (FC-22.3, D-064): the one labelled action behind "Stop the set" on the Agent Map.

        A person's decision (the pipeline requires one and a precondition digest of ``stop_facts``).  It needs the level a single task's cancel needs (edit) on EVERY member repository of the
        set as it was when the work was asked for; a group grants nothing, and asking for the work adds nothing (D-041).  It calls the same ``cancel_task`` the single-task Cancel calls, for each
        step that has not ended, in the order of the facts, so partial work is kept exactly as there.  It never stops halfway silently: a step that cannot be stopped is reported with its reason
        and the others still are.  The outcome of each step is returned and recorded in one ``CHANGESET_STOPPED`` audit row, beside the usual rows of each cancellation."""
        if not human:
            raise ConductorError("Stopping a set of work is a person's decision. Automation and services cannot do it. Ask from a person's device, or from the workstation.")
        controller = self._controller()
        set_id = self._resolve_for(reference, is_local)
        with controller.db.transaction(immediate=False) as connection:
            row = set_row(connection, set_id)
            self._require(row, principal_id, is_local, human, "edit")      # (the level on EVERY member, judged on the stored snapshot)
            view = derive(connection, set_id, controller=controller)
            todo = [(step["task_id"], step["repository_id"]) for step in view["steps"] if step["state"] not in _ENDED]
        outcomes: list[dict[str, Any]] = []
        for task_id, repository_id in todo:
            try:
                done = controller.cancel_task(task_id, actor=principal_id, reason=reason, actor_kind="person", actor_name=actor_name)
                outcomes.append({"task_id": task_id, "repository_id": repository_id, "outcome": "STOPPED", "state": str(done.get("state"))})
            except ConductorError as exc:
                outcomes.append({"task_id": task_id, "repository_id": repository_id, "outcome": "NOT_STOPPED", "reason": _text(exc, 300)})
            except Exception:  # noqa: BLE001 - one step's trouble must not leave the others unattempted
                LOG.exception("stopping step %s of set %s failed unexpectedly", task_id, set_id)
                outcomes.append({"task_id": task_id, "repository_id": repository_id, "outcome": "NOT_STOPPED", "reason": "The controller could not stop this step; see its log and look at the step."})
        stopped = [item["task_id"] for item in outcomes if item["outcome"] == "STOPPED"]
        failed = [item for item in outcomes if item["outcome"] == "NOT_STOPPED"]
        with controller.db.transaction() as connection:
            self._audit(connection, actor, "CHANGESET_STOPPED", "a person stopped the whole set of work", set_id=set_id, request_id=view["request_id"], group_id=view["group_id"],
                        reason_given=_text(reason or "", 300), outcomes=[{key: item[key] for key in ("task_id", "repository_id", "outcome")} for item in outcomes])
        if not outcomes:
            message = "Every step of this set had already ended, so there was nothing to stop."
        elif failed:
            message = (f"{len(stopped)} of {len(outcomes)} steps were stopped. {len(failed)} could not be stopped; each is listed with its reason, and the work already produced is kept. "
                       "Look at those steps and stop them one by one.")
        else:
            message = f"All {len(stopped)} unfinished steps were stopped. The work already produced is kept."
        return {"set_id": set_id, "stopped": stopped, "could_not_stop": [{key: item[key] for key in ("task_id", "repository_id", "reason")} for item in failed],
                "outcomes": outcomes, "complete": not failed, "message": message}

    def _resolve_for(self, reference: str, is_local: bool) -> str:
        """The set id for a decision.  Someone at the workstation is told what is wrong with the reference; anyone else gets the same words for a set that does not exist and one that is not shared."""
        try:
            return self.resolve(reference)
        except ConductorError:
            if is_local:
                raise
            raise ConductorError(request_authority.not_shared("set of work")) from None

    def reject(self, principal_id: str, is_local: bool, reference: str, digest: str, directions: str, *, human: bool, actor: str) -> dict[str, Any]:
        """Send every step that changed files back for another attempt with the person's directions, in one transaction; a new round starts.

        Needs review access on every member.  A step that builds on a step that is redone runs again from the new change (it waits for it as any dependent step does); a step out of
        attempts stays stopped and offers a corrected plan for its member; steps that finished with no change stay."""
        from . import stopped_work
        text = stopped_work.clean_directions(directions)
        controller = self._controller()
        set_id = self._resolve_for(reference, is_local)
        with controller.db.transaction() as connection:
            row = set_row(connection, set_id)
            self._require(row, principal_id, is_local, human, "review")
            view = derive(connection, set_id, controller=controller)
            if view["set_digest"] != digest:
                raise ConductorError("The set changed after you looked at it, so nothing was sent back. "
                                     f"Run `forgecommand changeset show {set_id}` (or reload the page), read it again and decide on what is there now.")
            if not self._can_reject(view):
                raise ConductorError(self._cannot("reject", view))
            changed = [step for step in view["steps"] if step["state"] in _REVIEW]
            if not changed:
                raise ConductorError("No step of this set is waiting for a decision, so there is nothing to send back. Retry or cancel the stopped step instead.")
            requeued: list[str] = []
            stopped: list[str] = []
            for step in changed:
                task_id = step["task_id"]
                controller._transition_in_transaction(connection, task_id, TaskState.REWORK, actor=actor, reason=f"Sent back with the whole set: {_text(text, 200)}")
                self._audit_step(connection, actor, task_id, step, set_id, view["round"], text)
                if step["attempt"] < step["attempts_allowed"]:
                    controller._transition_in_transaction(connection, task_id, TaskState.QUEUED, actor=actor, reason="Queued again with the directions given when the set was sent back")
                    connection.execute("UPDATE retry_decisions SET status='SUPERSEDED',applied_at=? WHERE task_id=? AND status IN ('PENDING','WAITING_APPROVAL')", (_now(controller), task_id))
                    controller.db.audit(connection, actor=actor, event_type="TASK_DIRECTIONS_RECORDED", reason="a person gave directions for the next attempt",
                                        controller_version=__version__, policy_version=controller.policy.version, task_id=task_id, repository_id=step["repository_id"],
                                        details={"directions": text, "for_attempt": step["attempt"] + 1, "cause": "SET_REJECTED", "checks_and_scope_unchanged": True, "set_id": set_id})
                    requeued.append(task_id)
                else:
                    stopped.append(task_id)
            connection.execute("INSERT INTO change_set_decisions(set_id,round,decision,set_digest,rollout_mode,actor,reason,occurred_at) VALUES(?,?,?,?,?,?,?,?)",
                               (set_id, view["round"], "REJECTED", digest, str(controller.settings.rollout_mode), actor[:128], text[:1000], _now(controller)))
            self._audit(connection, actor, "CHANGE_SET_REJECTED", "a person sent the whole set of changes back", set_id=set_id, request_id=view["request_id"], group_id=view["group_id"],
                        round=view["round"], set_digest=digest, steps=[step["task_id"] for step in changed], requeued=requeued, out_of_attempts=stopped)
        return {"set_id": set_id, "state": REJECTED, "round": view["round"] + 1, "sent_back": [step["task_id"] for step in changed], "queued_again": requeued, "out_of_attempts": stopped}

    def _audit_step(self, connection: Any, actor: str, task_id: str, step: Mapping[str, Any], set_id: str, round_number: int, directions: str) -> None:
        controller = self._controller()
        controller.db.audit(connection, actor=actor, event_type="CHANGE_SET_STEP_SENT_BACK", reason="the whole set was sent back, so this step's change was too",
                            controller_version=__version__, policy_version=controller.policy.version, task_id=task_id, repository_id=step["repository_id"],
                            details={"set_id": set_id, "round": round_number, "directions": directions[:1000], "attempt": step["attempt"]})

    @staticmethod
    def _cannot(action: str, view: Mapping[str, Any]) -> str:
        state = view["state"]
        if state == BLOCKED:
            first = (view.get("blocked_steps") or [None])[0]
            where = "" if first is None else f" Open it with `forgecommand task show {first['task_id']}`."
            return ("A step of this set has stopped, so it cannot be approved." + where + " Retry it, plan it again with directions, or cancel it; or reject the set "
                    f"(`forgecommand changeset reject {view['set_id']} --directions \"...\"`). Nothing lands until the whole set is approved.")
        if state == COLLECTING and view.get("stale_steps"):
            first = view["stale_steps"][0]
            return (f"A step cannot be {action}d yet: '{first['title'] or first['task_id']}' in {first['repository_id']} was run on a change that has since been sent back or replaced, "
                    "so it has to be done again. When it waits for your decision, reject the set to send it back, or cancel it.")
        if state == COLLECTING:
            return "Some steps are not ready for a decision yet, and the changes are decided together. Wait until every step is ready, then decide."
        if state == REJECTED:
            return "This set was sent back and its steps are being redone. It can be decided again when they have all finished."
        if state == COMPLETE:
            return "Every step finished with no change, so there is nothing to " + action + "."
        if state == CANCELLED:
            return "Every step of this set was canceled, so there is nothing to " + action + "."
        return f"This set is {state.lower()}, so it cannot be {action}d now."


def _now(controller: Any) -> str:
    from .database import utc_now
    return utc_now()
