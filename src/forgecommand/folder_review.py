"""FC-37.13f1 (D-148): what the review page says about a step whose work goes to a person's own folder, and the two choices it offers (``folder.write`` and ``folder.restore``).

Read only.  The page's read opens nothing in the person's folder, with one exception: the report of a write that was cut short, and only for the person it belongs to (``folder_swap.report_write``).
The choices are offers: the intents judge everything again when they run.  Anything that cannot be told fails closed (no choice, and a sentence that says why)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

from . import dependency_state, folder_import as fi, folder_swap, folder_write
from . import writable_folders as wf
from .errors import ConductorError

UNFINISHED = ("STARTED", "RESTORE_STARTED")
NOT_MINE = "Only the person this folder belongs to can write to it."
UNREADABLE_LIST = "The list of folders that may receive work cannot be read now. Ask an administrator to run forgecommand setup setting list on the workstation to see what is wrong, then refresh this page."
NOT_SHADOW = "Writing to a person's folder, and putting a write back, are available only in SHADOW mode, and this controller is not in it. Ask an administrator."
STOPPED = "The emergency stop is on, and a write to a folder changes files. Clear the emergency stop first, then refresh this page."
NOT_APPROVED = "When this step is approved you can write it to this folder. Approving writes nothing."
WRITTEN = "This result is already written to the folder. To undo it, use the button below."
EMPTY = "This step changed no files, so there is nothing to write."
NO_DIGEST = "The controller could not read the current state for the choice below, so it is not offered. Refresh this page and try again."
NO_REPORT = "The report of this write could not be made now. Nothing has been changed or retried."
WRITE_EFFECT = ("Writes the approved result into your folder. A folder without Git gets the files, each file it replaces or deletes first copied to a private place so the write can be put back. "
                "A folder with Git gets one bundle file inside its .git and commands for you to run; no working file of yours moves. A large write holds up other work while it runs.")
BUNDLE_WRITTEN = "This result is already handed over to the folder as a Git bundle; it is not merged. To remove the bundle, use the button below."
UNKNOWN_RUNNING = "Whether a write to this folder is still running could not be told. Refresh this page."
RESTORE_EFFECT = ("Puts the folder back as it was before this write: each file is restored from the private copy, and anything you changed since is left as it is and named. "
                  "A large restore holds up other work while it runs.")
REMOVE_EFFECT = ("Removes the bundle file this hand-over put in your folder's .git. Removing it does not undo a fetch or merge you already ran from it. A large restore holds up other work while it runs.")


def _choice(key: str, label: str, effect: str, intent: str, target: str, params: dict[str, Any], digest: str | None, target_title: str | None = None) -> dict[str, Any]:
    return {"key": key, "target_title": target_title, "label": label, "effect": effect, "intent": intent, "action": None, "target": target, "params": params, "human_only": True, "needs_reason": False,
            "default_reason": "", "confirm": None, "precondition_digest": digest}


def _digest(service: Any, intent: str, target: str, params: dict[str, Any]) -> str | None:
    if service is None:
        return None
    try:
        return service.precondition(intent, target, params)["precondition_digest"]
    except ConductorError:
        return None      # fail closed: a choice without a digest cannot be submitted


def _newest(db: Any, task_id: str) -> Mapping[str, Any] | None:
    rows = db.query("SELECT w.write_id,w.route,w.candidate_sha,w.attempt_id,w.repository_id,"
                    "(SELECT e.event FROM folder_write_events e WHERE e.write_id=w.write_id ORDER BY e.event_id DESC LIMIT 1) AS state,"
                    "(SELECT e.occurred_at FROM folder_write_events e WHERE e.write_id=w.write_id ORDER BY e.event_id DESC LIMIT 1) AS at,"
                    "(SELECT e.detail_json FROM folder_write_events e WHERE e.write_id=w.write_id ORDER BY e.event_id DESC LIMIT 1) AS detail "
                    "FROM folder_writes w WHERE w.task_id=? ORDER BY w.rowid DESC LIMIT 1", (task_id,))
    return rows[0] if rows else None


def _detail(raw: Any) -> dict[str, Any]:
    try:
        value = json.loads(raw) if isinstance(raw, str) else None
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


HANDED_OVER_SENTENCE = " Done here means handed over, not merged: the merge is yours."
COMMANDS_BELOW = "  (the commands are in the box below)"


def _without_commands(text: str | None, commands: list[str]) -> str | None:
    """FC-37.13f3c: the page shows a hand-over's commands once, in their own box as recorded.  The recorded report is kept whole in the record; the copy shown here leaves out the lines that are those commands (a pointer takes the first one's place)
    and the sentence the state line above it already says.  Everything else the report says is kept."""
    if not isinstance(text, str) or not commands:
        return text
    wanted = {"  " + item for item in commands}
    kept: list[str] = []
    for line in text.split("\n"):
        if line in wanted:
            if COMMANDS_BELOW not in kept:
                kept.append(COMMANDS_BELOW)
            continue
        kept.append(line)
    return "\n".join(kept).replace(HANDED_OVER_SENTENCE, "")


def _report(controller: Any, row: Mapping[str, Any], mine: bool, copies_root: Path) -> dict[str, Any]:
    """running, text and what the record keeps, for the newest write of the step."""
    state = str(row["state"])
    out: dict[str, Any] = {"running": None, "text": None, "text_cut": False, "left": [], "left_more": 0, "commands": [], "branch": None}
    from .intents import FOLDER_LEFT_ITEM, FOLDER_LEFT_SHOWN, FOLDER_TEXT_LIMIT
    if state in UNFINISHED:
        out["running"] = folder_swap.write_running(copies_root, str(row["repository_id"]))
        if mine:
            try:
                report = folder_swap.report_write(controller, str(row["write_id"]), copies_root)
                out.update(running=report.running, text=report.text)
            except Exception:      # noqa: BLE001 - a refusal or an error leaves the running answer and a fixed sentence
                out["text"] = NO_REPORT
    else:
        detail = _detail(row["detail"])
        text = detail.get("report")
        out["text"] = text if isinstance(text, str) else None
        left = detail.get("left")
        if isinstance(left, list):
            kept = [str(item)[:FOLDER_LEFT_ITEM] for item in left[:FOLDER_LEFT_SHOWN]]
            more = detail.get("left_more")
            out["left"], out["left_more"] = kept, max(0, len(left) - len(kept)) + (more if type(more) is int and more > 0 else 0)
        if state == "DONE" and row["route"] == "BUNDLE":      # (as recorded, never rebuilt)
            commands, branch = detail.get("commands"), detail.get("branch")
            out["commands"] = [str(item) for item in commands[:20]] if isinstance(commands, list) else []
            out["branch"] = str(branch) if isinstance(branch, str) else None
            out["text"] = _without_commands(out["text"], out["commands"])
    if isinstance(out["text"], str):
        out["text_cut"] = len(out["text"]) > FOLDER_TEXT_LIMIT
        out["text"] = out["text"][:FOLDER_TEXT_LIMIT]
    return out


def step_facts(controller: Any, service: Any, task: Mapping[str, Any], summary: Mapping[str, Any] | None, viewer: Any, may_review: bool, copies_root: Path) -> dict[str, Any] | None:
    """The folder block of one step, or ``None`` when its repository has no folder bound (so other steps' pages do not change)."""
    db = controller.db
    task_id, repository_id = str(task["task_id"]), str(task.get("repository_id"))
    binding = fi.binding_of(db, repository_id)
    if binding is None:
        return None
    try:
        folders: tuple[Any, ...] | None = tuple(service._writable_folders()) if service is not None else None
    except Exception:      # noqa: BLE001 - fail closed
        folders = None
    mine = False
    if viewer is not None and may_review and folders is not None:
        try:
            entry = wf.listed_for(binding["path"], folders, viewer)
        except (wf.WritableFolderError, wf.DirectoryGrantError):
            entry = None
        mine = entry is not None and entry.account == binding["account"]
    row = _newest(db, task_id)
    write: dict[str, Any] | None = None
    if row is not None:
        write = {"write_id": row["write_id"], "route": row["route"], "state": row["state"], "at": row["at"], "candidate_sha": row["candidate_sha"], **_report(controller, row, mine, copies_root)}
    # the folder's newest unfinished write, when it is on another step
    held = db.query(f"SELECT w.write_id,w.task_id,w.route,{fi._NEWEST} AS state FROM folder_writes w WHERE w.repository_id=? AND {fi._UNFINISHED} ORDER BY w.created_at DESC, w.write_id DESC LIMIT 1", (repository_id,))
    blocking: dict[str, Any] | None = None
    if held and str(held[0]["task_id"]) != task_id:
        titled = db.query("SELECT display_name,objective FROM tasks WHERE task_id=?", (held[0]["task_id"],))
        title = (titled[0]["display_name"] or titled[0]["objective"]) if titled else None
        blocking = {"write_id": held[0]["write_id"], "task_id": held[0]["task_id"], "title": title, "state": held[0]["state"], "route": held[0]["route"],
                    "running": folder_swap.write_running(copies_root, repository_id)}
    with db.transaction(immediate=False) as connection:
        approval = dependency_state.approval_binding(connection, task_id)
    stopped = bool(service is not None and service._db_flag("emergency_stop"))
    shadow = controller.settings.rollout_mode == "SHADOW"
    why_not: str | None = None
    wants_write = wants_restore = False
    restore_on: tuple[str, str, str] | None = None      # (target step, write id, route)
    own_open = write is not None and write["state"] in UNFINISHED
    if blocking is not None:      # whatever is unfinished in the folder decides first
        if blocking["running"] is False:
            restore_on = (str(blocking["task_id"]), str(blocking["write_id"]), str(blocking["route"]))
    elif own_open:
        if write["running"] is False:
            restore_on = (task_id, str(write["write_id"]), str(write["route"]))
    elif write is not None and write["state"] in ("DONE", "FAILED", "RESTORE_FAILED"):
        restore_on = (task_id, str(write["write_id"]), str(write["route"]))
    gates = mine and shadow and not stopped and folders is not None
    waiting: list[tuple[str, str]] = []
    if not mine:
        why_not = NOT_MINE
    elif folders is None:
        why_not = UNREADABLE_LIST
    elif not shadow:
        why_not = NOT_SHADOW
    elif stopped:
        why_not = STOPPED
    elif (own_open and write["running"] is True) or (blocking is not None and blocking["running"] is True):
        why_not = "A write to this folder is running now. Wait for it to finish, then refresh this page."
    elif (own_open and write["running"] is None) or (blocking is not None and blocking["running"] is None):
        why_not = UNKNOWN_RUNNING
    elif own_open or blocking is not None:
        where = "here" if blocking is None else f"on the step {blocking['title'] or blocking['task_id']}"
        why_not = f"An earlier write to this folder did not finish, so a new one must not go over it. Put it back first, {where}."
    elif approval is None:
        why_not = NOT_APPROVED
    elif write is not None and write["state"] == "DONE" and write["candidate_sha"] == approval["candidate_sha"]:
        why_not = BUNDLE_WRITTEN if write["route"] == "BUNDLE" else WRITTEN
    elif summary is not None and int(summary.get("files_total") or 0) == 0:
        why_not = EMPTY
    else:
        try:
            waiting = folder_write.unwritten_dependencies(controller, task_id)
        except Exception:      # noqa: BLE001 - an exception refuses the offer
            why_not = "The earlier steps this one builds on could not be checked now. Refresh this page and try again."
        else:
            if waiting:
                listed = "; ".join(f"{name} ({why})" for name, why in waiting[:5]) + (f"; and {len(waiting) - 5} more" if len(waiting) > 5 else "")
                why_not = f"This step builds on earlier steps that are not written to the folder: {listed}. Write those first, in order, then write this one."
            else:
                wants_write = True
    wants_restore = gates and restore_on is not None
    choices: list[dict[str, Any]] = []
    if wants_write:
        digest = _digest(service, "folder.write", task_id, {})
        if digest is not None:
            choices.append(_choice("F", "Write to my folder", WRITE_EFFECT, "folder.write", task_id, {}, digest))
        else:
            why_not = NO_DIGEST
    if wants_restore:
        assert restore_on is not None
        target, write_id, route = restore_on
        digest = _digest(service, "folder.restore", target, {"write_id": write_id})
        if digest is not None:
            bundle = route == "BUNDLE"
            other = blocking is not None and target != task_id
            choices.append(_choice("U", "Remove the bundle" if bundle else "Put the folder back", REMOVE_EFFECT if bundle else RESTORE_EFFECT, "folder.restore", target, {"write_id": write_id}, digest,
                                   str(blocking["title"] or blocking["task_id"]) if other and blocking is not None else None))
        elif why_not is None:
            why_not = NO_DIGEST
    return {"path": binding["path"], "mine": mine, "why_not": why_not, "write": write, "blocking": blocking, "choices": choices, "approved": approval is not None}


def next_step(item: Mapping[str, Any]) -> str | None:
    """One sentence for a step that is approved and not yet written (the page's next steps)."""
    folder = item.get("folder")
    if not isinstance(folder, Mapping) or not folder.get("approved"):
        return None
    write = folder.get("write")
    if isinstance(write, Mapping) and write.get("state") == "DONE":
        return None
    if not any(isinstance(choice, Mapping) and choice.get("intent") == "folder.write" for choice in folder.get("choices") or []):
        return None
    return f"{item.get('title') or item['task_id']}: approved, and not written to the folder yet. Approving wrote nothing; the step's card has the button to write it when you are ready."
