"""FC-37.13e2 (D-147): an administrator's way forward when a person's folder with Git is on a commit that does not descend from the managed ``main``.

That happens when the folder's history was rewritten (an amend, a reset), or when Git was started in a folder after a first import without it.  An import then refuses, because a later import must descend from the
managed ``main`` (``folder_import._take_head``).  Two command-line verbs (``forgecommand folder history`` and ``folder accept-history``; workstation only, as ``account`` is; no route, intent, page or migration) read
this and move the managed copy's ``main`` to the folder's ``HEAD``.

* **What moves** is the managed copy only; the person's folder is never changed, and no Git runs in their repository: the allow-listed copy of its ``.git`` and ``fi._fetch_head`` are what an import uses.
* **Under the folder's lock** (``folder_swap._locked``, the one a write, a restore and a later import take), in this order: the situation is judged as an import judges it, ``HEAD`` is read and must be the ``--commit``
  that was shown; then the audit row ``FOLDER_HISTORY_MOVE_STARTED``; the old ``main`` is kept under ``refs/forgecommand/before-history/<full id>`` (never deleted by this work, so the old history and everything recorded
  against it stays reachable); the new commit is held under ``refs/forgecommand/history-incoming/<full id>``; the working tree and index; ``update-ref refs/heads/main <new> <old>`` (compare and swap); the audit row
  ``FOLDER_HISTORY_MOVED``; the incoming ref is dropped.
* **A cut-short move** is finished by the same command.  The edited-files refusal comes before ``STARTED``, so a ``STARTED`` row for this ``from`` and no ``MOVED`` row proves the managed checkout was clean when
  it began and every later change is the move's own: the repeat uses ``read-tree --reset -u``.  With ``main`` already at the new commit and such a row, the repeat writes ``MOVED`` once.  Git's ``main`` is the truth;
  the unmatched row is the trace.
* **Open steps** (any step of the folder not finished, but for a reviewed one already written) refuse the move, naming up to eight: its result could be built on the history the move drops.  A result built on dropped history is
  refused at ``folder_write.plan_write`` and under the lock in ``folder_bundle.carry_out`` (``folder_write.refuse_dropped_history``).

Nothing here is reached by a route or an intent.  Everything is said in plain words, and a refusal says that nothing moved.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from . import dependency_state
from . import folder_import as fi
from . import states
from . import writable_folders as wf

STARTED = "FOLDER_HISTORY_MOVE_STARTED"
MOVED = "FOLDER_HISTORY_MOVED"
INCOMING = "refs/forgecommand/history-incoming/"
SCRATCH_LABEL = ".folder-import-history-"         # (swept at controller start with the import's scratch)
STEPS_SHOWN = 8
MAX_REASON = 500
FULL_ID = re.compile(r"^[0-9a-f]{40}$")
_NOTHING = "Nothing was moved and nothing in the folder was touched."
STAYS_WORDS = ("The old commits stay in the managed copy on this machine, including anything the rewrite was meant to remove, and no command here purges them; rotate anything the rewrite removed. Later work on this "
               "folder can still read them, because agents get linked worktrees of the managed copy. A clean start is the folder under a new listed path, which makes a new managed copy. Merging a hand-over already "
               "delivered to the person's repository brings the old commits back, and that is their own act in their own repository. Nothing is sent anywhere by this act, no cloud grant changes (a folder holds none), "
               "and a later request's check and digest apply to the new HEAD as ever.")


def _refused(text: str) -> fi.FolderImportError:
    return fi.FolderImportError(text)


def _short(commit: str | None) -> str:
    return "none" if not commit else commit[:12]


def _reason(value: Any) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if not text or len(text) > MAX_REASON or any(ord(character) < 32 or ord(character) == 127 for character in text):
        raise _refused(f"A reason of 1 to {MAX_REASON} characters, on one line, is needed to say why the history is accepted; it is kept in the history of changes. {_NOTHING} Run the command again with --reason.")
    return text


def arguments(commit: Any, reason: Any) -> tuple[str, str]:
    """The commit (the full id) and the reason (one line), or the refusal that says what is wrong with them."""
    if not isinstance(commit, str) or not FULL_ID.fullmatch(commit):
        raise _refused(f"--commit must be the full 40-character commit id that `forgecommand folder history` shows, and {str(commit)[:80]!r} is not one. {_NOTHING} Copy it from that command's output.")
    return commit, _reason(reason)


# ====================================================================================================== what is recorded
def _rows(controller: Any, repository_id: str) -> list[dict[str, Any]]:
    """The ``STARTED`` rows of this folder that no later ``MOVED`` row with the same ``from`` closes, newest first."""
    found = controller.db.query(
        "SELECT s.audit_id, s.details_json FROM audit_events s WHERE s.event_type=? AND json_extract(s.details_json,'$.repository_id')=? AND NOT EXISTS ("
        "SELECT 1 FROM audit_events m WHERE m.event_type=? AND m.audit_id>s.audit_id AND json_extract(m.details_json,'$.repository_id')=? "
        "AND json_extract(m.details_json,'$.from')=json_extract(s.details_json,'$.from')) ORDER BY s.audit_id DESC", (STARTED, repository_id, MOVED, repository_id))
    rows: list[dict[str, Any]] = []
    for audit_id, text in found:
        try:
            details = json.loads(text)
        except ValueError:
            continue
        if isinstance(details, dict) and isinstance(details.get("from"), str) and isinstance(details.get("to"), str):
            rows.append({"audit_id": int(audit_id), "from": details["from"], "to": details["to"], "reason": str(details.get("reason", ""))})
    return rows


def _audit(controller: Any, event: str, repository_id: str, commit: str, reason: str, details: dict[str, Any], *, actor: str) -> int:
    db = controller.db
    with db.transaction() as connection:
        return int(db.audit(connection, actor=actor, event_type=event, reason=reason, controller_version=__version__, policy_version=fi.POLICY, commit_sha=commit,
                            details={"repository_id": repository_id, **details}))


def open_steps(controller: Any, repository_id: str) -> list[tuple[str, str]]:
    """``(step, state)`` of every step of this folder that is open: not in ``states.TERMINAL_STATES``, except one waiting for review whose newest write ended ``DONE`` for its current approval (a step
    approved and not yet written is open: writing it later would otherwise reach a bundle with no prerequisite).  A state added later counts as open until it is made terminal."""
    found: list[tuple[str, str]] = []
    terminal = {str(item.value) for item in states.TERMINAL_STATES}
    with controller.db.transaction(immediate=False) as connection:
        for task_id, state in connection.execute("SELECT task_id,state FROM tasks WHERE repository_id=? ORDER BY created_at, task_id", (repository_id,)).fetchall():
            state = str(state)
            if state in terminal:
                continue
            if state in dependency_state.REVIEW_STATES and _written(connection, str(task_id)):
                continue
            found.append((str(task_id), state))
    return found


def _written(connection: Any, task_id: str) -> bool:
    named = dependency_state.approval_binding(connection, task_id)
    if named is None:
        return False
    write = connection.execute("SELECT write_id,attempt_id,candidate_sha FROM folder_writes WHERE task_id=? ORDER BY rowid DESC LIMIT 1", (task_id,)).fetchone()
    if write is None or (str(write[1]), str(write[2])) != (named["attempt_id"], named["candidate_sha"]):
        return False
    event = connection.execute("SELECT event FROM folder_write_events WHERE write_id=? ORDER BY event_id DESC LIMIT 1", (str(write[0]),)).fetchone()
    return event is not None and str(event[0]) == "DONE"


def handovers(controller: Any, repository_id: str) -> list[tuple[str, str]]:
    """``(write, step)`` of every hand-over of this folder (a bundle) that was delivered and not put back."""
    rows = controller.db.query(f"SELECT w.write_id, w.task_id FROM folder_writes w WHERE w.repository_id=? AND w.route='BUNDLE' AND {fi._NEWEST}='DONE' ORDER BY w.created_at, w.write_id", (repository_id,))
    return [(str(row[0]), str(row[1])) for row in rows]


def _listed(items: Sequence[Sequence[str]]) -> str:
    shown = "; ".join(f"{first} ({second})" for first, second in items[:STEPS_SHOWN])
    return shown + (f"; and {len(items) - STEPS_SHOWN} more" if len(items) > STEPS_SHOWN else "")


# ====================================================================================================== what the folder and the copy hold
def _kept(managed: Path) -> list[str]:
    return sorted(set(fi._run(managed, "for-each-ref", "--format=%(objectname)", fi.KEPT_PREFIX).decode("ascii", errors="replace").split()))


def _managed_main(controller: Any, repository_id: str, binding: Any, managed: Path, path: str) -> str:
    if binding is None or repository_id not in controller.registry.repositories:
        raise _refused(f"The folder {path} has not been imported, so there is no managed copy whose history could be moved. {_NOTHING} Describe the work in it first; that imports it.")
    if not managed.is_dir():
        raise _refused(f"{repository_id} is recorded for this folder but its managed copy {managed} is missing. {_NOTHING} Ask an administrator to look at it.")
    main = fi._resolve_main(managed)
    if main is None:
        raise _refused(f"The managed copy {managed} has no main branch. {_NOTHING} Ask an administrator to look at it.")
    return main


def _descends(repo: Path, main: str, head: str, path: str) -> bool:
    done = fi._git_call(repo, path, "merge-base", "--is-ancestor", main, head)
    if done.returncode == 0:
        return True
    if done.returncode == 1:
        return False
    raise fi._git_stopped(done)


def _relation(controller: Any, path: str, folders: Sequence[wf.WritableFolder], viewer: Any, scratch: Path) -> dict[str, Any]:
    """Judge the situation as an import does, read the folder and say how its ``HEAD`` stands to the managed ``main``.  Returns the facts, with ``looked`` and ``repo`` (the scratch repository holding ``HEAD``'s
    history, ``None`` when ``HEAD`` is ``main``) for the caller to use and close."""
    repository_id, entry, identity, binding, managed = fi._situation(controller, path, folders, viewer)
    main = _managed_main(controller, repository_id, binding, managed, path)
    looked = fi._look(path, identity, scratch)
    try:
        facts: dict[str, Any] = {"repository_id": repository_id, "path": path, "managed": str(managed), "account": entry.account, "main": main, "looked": looked, "repo": None, "head": looked.head}
        if not looked.git:
            return {**facts, "relation": "NO_GIT"}
        assert looked.head is not None
        if looked.head == main:
            return {**facts, "relation": "SAME"}
        repo, seen = fi._scratch_repository(scratch, managed)
        fi._object_format_ok(repo)
        if seen != main:
            raise fi.FolderChanged(fi.CHANGED_WORDS.format(why="the managed copy moved while the folder was being read"))
        fi._fetch_head(repo, looked, path)
        return {**facts, "repo": repo, "relation": "DESCENDS" if _descends(repo, main, looked.head, path) else "DIVERGED"}
    except BaseException:
        os.close(looked.root)
        raise


def history(controller: Any, path: str, folders: Sequence[wf.WritableFolder], viewer: Any) -> dict[str, Any]:
    """``forgecommand folder history``: where the folder's ``HEAD`` stands to the managed ``main``, the open steps that would refuse a move and the hand-overs that were delivered.  Changes nothing."""
    try:
        workspace = controller.settings.workspace_directory()
        workspace.mkdir(parents=True, exist_ok=True)
        scratch = fi._prepare_scratch(workspace, SCRATCH_LABEL)
        try:
            facts = _relation(controller, path, folders, viewer, scratch)
            os.close(facts.pop("looked").root)
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
    except OSError as exc:
        raise _refused(f"The controller could not read the folder or make a scratch copy of it ({exc.strerror}). {_NOTHING} Free some space on the machine or check the workspace folder, then try again.") from exc
    facts.pop("repo", None)
    repository_id = facts["repository_id"]
    steps = open_steps(controller, repository_id)
    over = handovers(controller, repository_id)
    cut = _rows(controller, repository_id)
    facts["cut_here"] = _cut_here(facts, cut)
    return {**facts, "summary": _summary(facts, steps, over), "open_steps": [{"step": task, "state": state} for task, state in steps[:STEPS_SHOWN]], "open_steps_more": max(0, len(steps) - STEPS_SHOWN),
            "handovers": [{"write": write, "step": task} for write, task in over[:STEPS_SHOWN]], "handovers_more": max(0, len(over) - STEPS_SHOWN),
            "kept": len(_kept(Path(facts["managed"]))), "cut_short": cut[0] if cut else None, "stays": STAYS_WORDS}


def _cut_here(facts: dict[str, Any], cut: Sequence[dict[str, Any]]) -> bool:
    """A move from this ``main`` was cut short and the folder has since come to rest on ``main`` or on a commit that builds on it: a normal import refuses the half-moved managed copy as edited, so the move itself must finish."""
    return facts["relation"] in ("SAME", "DESCENDS") and any(row["from"] == facts["main"] for row in cut)


def _steps_words(steps: Sequence[Sequence[str]]) -> str:
    return (f"{len(steps)} open step{'s' if len(steps) != 1 else ''} would refuse that now: {_listed(steps)}; cancel {'them' if len(steps) != 1 else 'it'}, or write the approved ones first. " if steps else "No open step stands in the way. ")


def _summary(facts: dict[str, Any], steps: Sequence[Sequence[str]], over: Sequence[Sequence[str]]) -> str:
    path, relation = facts["path"], facts["relation"]
    if relation == "NO_GIT":
        text = f"The folder {path} has no Git repository, so it has no history to accept."
    elif facts.get("cut_here"):
        text = (f"A move of the managed copy's history was cut short, and the folder {path} is now on {facts['head']}, which {'is' if relation == 'SAME' else 'builds on'} the managed copy's main{'' if relation == 'SAME' else ' (' + facts['main'] + ')'}. "
                f"A normal request would refuse the half-moved managed copy. To finish the move: forgecommand folder accept-history {path} --commit {facts['head']} --reason \"...\". " + _steps_words(steps) + STAYS_WORDS)
    elif relation == "SAME":
        text = f"The folder {path} is on the managed copy's main, so there is nothing to accept."
    elif relation == "DESCENDS":
        text = f"The folder {path} builds on the managed copy's main, so its history was not rewritten: a normal request imports it, and there is nothing to accept."
    else:
        text = (f"The folder {path} is on {facts['head']}, which does not build on the managed copy's main ({facts['main']}). To accept it: forgecommand folder accept-history {path} --commit {facts['head']} --reason \"...\". "
                + _steps_words(steps) + STAYS_WORDS)
    if over:
        text += f" {len(over)} hand-over{'s' if len(over) != 1 else ''} to this folder {'were' if len(over) != 1 else 'was'} delivered and not restored ({_listed(over)}); merging one brings old commits back."
    return text


def refusal_of(facts: dict[str, Any], commit: str, steps: Sequence[Sequence[str]]) -> fi.FolderImportError | None:
    """The refusal a move would meet given these facts, or ``None``.  Shared by the command's question and the move itself."""
    path, head, main = facts["path"], facts["head"], facts["main"]
    relation = facts["relation"]
    if relation == "NO_GIT":
        return _refused(f"The folder {path} has no Git repository, so it has no history to accept. {_NOTHING} If it should be on Git, start Git in it and make a first commit, then describe the work again.")
    if commit != head:
        return _refused(f"--commit {commit} is not the commit {path} is on now ({head}). The act is bound to the commit that was shown, so it was refused. {_NOTHING} Run `forgecommand folder history {path}`, "
                        "check the commit it shows, then run this command again with that commit.")
    if relation == "SAME" and not facts.get("cut_here"):
        return _refused(f"The folder {path} is already on the managed copy's main (commit {_short(main)}), so there is no history to accept. {_NOTHING}")
    if relation == "DESCENDS" and not facts.get("cut_here"):
        return _refused(f"The commit that {path} is on ({_short(head)}) builds on the managed copy's main ({_short(main)}), so its history was not rewritten and this command is not needed. {_NOTHING} "
                        "A normal request imports it: describe the work again.")
    if steps:
        return _refused(f"{len(steps)} step{'s' if len(steps) != 1 else ''} of this folder {'are' if len(steps) != 1 else 'is'} still open: {_listed(steps)}. Moving the history now could leave "
                        f"{'them' if len(steps) != 1 else 'it'} built on commits it drops. {_NOTHING} Cancel those steps, or write the approved ones to the folder first, then run this command again.")
    return None


def plan_lines(facts: dict[str, Any], commit: str, reason: str) -> list[str]:
    """What the question shows before a move: what moves and what stays."""
    return [f"The folder {facts['path']} is on {commit}, which does not build on the managed copy's main ({facts['main']}).",
            f"Move the managed copy's main from {_short(facts['main'])} to {_short(commit)}, and its files with it. Reason: {reason}",
            "The old main is kept in the managed copy under " + fi.KEPT_PREFIX + facts["main"] + ", so the old history, and every step, review and write recorded against it, stays reachable.",
            "The person's folder is not changed, and no Git runs in it.", STAYS_WORDS]


def _midway(exc: BaseException, path: str) -> fi.FolderImportError:
    detail = str(exc).strip().splitlines()[-1:] or ["no detail"]
    return _refused(f"The move of the history of {path} stopped part way ({detail[0][:240]}). The managed copy may be partly moved; the folder itself was not touched and nothing is lost. "
                    "Run the same command again to finish it, or ask an administrator.")


def accept(controller: Any, path: str, folders: Sequence[wf.WritableFolder], viewer: Any, *, commit: str, reason: str, actor: str) -> dict[str, Any]:
    """``forgecommand folder accept-history``: move the managed copy's ``main`` to the commit the folder is on, bound to ``commit`` (it must be the ``HEAD`` read under the lock).  See the module's words.  A repeat finishes
    a move that was cut short.  Raises ``FolderImportError`` and moves nothing, except from the point the ``STARTED`` row is written, where it says the move is partly done and how to finish it."""
    commit, reason = arguments(commit, reason)
    held = contextlib.ExitStack()
    started = False
    try:
        workspace = controller.settings.workspace_directory()
        workspace.mkdir(parents=True, exist_ok=True)
        scratch = fi._prepare_scratch(workspace, SCRATCH_LABEL)
        looked = None
        try:
            wf.check(path, folders, viewer)      # (rule 2 first, so a path that is not the asker's makes no lock)
            fi.hold_lock(held, controller, fi.folder_repository_id(path), nothing="nothing was moved")
            mark = fi._write_mark(controller, path)
            facts = _relation(controller, path, folders, viewer, scratch)
            looked = facts.pop("looked")
            repository_id, managed, main, head = facts["repository_id"], Path(facts["managed"]), facts["main"], facts["head"]
            cut = _rows(controller, repository_id)
            facts["cut_here"] = _cut_here(facts, cut)
            if facts["relation"] == "SAME" and commit == head:
                closing = next((row for row in cut if row["to"] == main), None)
                if closing is not None:
                    started = True
                    return _finish(controller, repository_id, managed, closing, main, reason, actor, path)
            steps = open_steps(controller, repository_id)
            refusal = refusal_of(facts, commit, steps)
            if refusal is not None:
                raise refusal
            repo = facts["repo"]
            same = facts["relation"] == "SAME"      # (only a cut-short move gets here on ``main`` itself: the files are made ``main``'s again and ``main`` stays)
            if not same:
                assert repo is not None
                _tracked, _submodules = fi._head_tree(repo, head, path)       # (the caps and refusals of an import: a tree too large or unreadable is refused before anything moves)
            resume = next((row for row in cut if row["from"] == main), None)
            git_dir = managed / ".git"
            if not git_dir.is_dir():
                raise _refused(f"The managed copy {managed} is not a working copy. {_NOTHING} Ask an administrator to look at it.")
            fi._write_attributes(git_dir)
            fi._object_format_ok(managed)
            if resume is None:
                fi._HARDENED(managed, "update-index", "-q", "--refresh", check=False)
                try:
                    edited = fi._HARDENED(managed, "diff-index", "--quiet", "HEAD", "--", check=False).returncode != 0
                except (OSError, subprocess.SubprocessError) as exc:
                    raise _refused(f"Git could not run. {_NOTHING} Check that git is installed and the workspace folder is writable.") from exc
                if edited:
                    raise _refused(f"The managed copy {managed} has files that were edited. {_NOTHING} Ask an administrator to look at it.")
            fi._same_mark(controller, path, mark)      # (everything is read and judged, and nothing has moved)
            row = resume if resume is not None and resume["to"] == commit else None
            started = True
            if row is None:
                audit_id = _audit(controller, STARTED, repository_id, commit, reason, {"from": main, "to": commit, "actor": actor, "reason": reason}, actor=actor)
                row = {"audit_id": audit_id, "from": main, "to": commit, "reason": reason}
            if same:
                fi._run(managed, "read-tree", "--reset", "-u", main)
            else:
                _move(managed, repo, main, commit, reset=resume is not None)
            moved = _audit(controller, MOVED, repository_id, commit, reason, {"from": main, "to": commit, "started": row["audit_id"], "actor": actor, "reason": reason, "resumed": resume is not None}, actor=actor)
            fi._HARDENED(managed, "update-ref", "-d", INCOMING + commit, check=False)
            return {"status": "MOVED", "repository_id": repository_id, "path": str(managed), "from": main, "to": commit, "kept_ref": None if same else fi.KEPT_PREFIX + main, "finished_again": resume is not None, "audit_id": moved, "stays": STAYS_WORDS}
        finally:
            if looked is not None:
                os.close(looked.root)
            shutil.rmtree(scratch, ignore_errors=True)
    except OSError as exc:
        if started:
            raise _midway(exc, path) from exc
        raise _refused(f"The controller could not read the folder or make a scratch copy of it ({exc.strerror}). {_NOTHING} Free some space on the machine or check the workspace folder, then try again.") from exc
    except fi.FolderImportError as exc:
        if started:
            raise _midway(exc, path) from exc
        raise
    finally:
        held.close()


def _move(managed: Path, repo: Path, old: str, new: str, *, reset: bool) -> None:
    """The managed copy's part, in order: keep the old ``main``, hold the new commit, working tree and index, then ``main`` by compare and swap.  A failure of the last step puts the files back (not on a repeat, where
    the state is unknown and a further repeat finishes it)."""
    fi._run(managed, "update-ref", fi.KEPT_PREFIX + old, old)
    incoming = INCOMING + new
    fi._run(managed, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", str(repo), f"+{fi._TEMP_REF}:{incoming}")
    if fi._resolve_ref(managed, incoming) != new:
        raise fi.FolderChanged(fi.CHANGED_WORDS.format(why="the commit that arrived is not the commit the folder is on"))
    if reset:
        fi._run(managed, "read-tree", "--reset", "-u", new)
    else:
        fi._run(managed, "read-tree", "-m", "-u", old, new)
    try:
        fi._run(managed, "update-ref", "refs/heads/main", new, old)
    except Exception:      # (an interruption puts nothing back: the repeat finishes the move, so a kill and Ctrl-C leave the same trace)
        if not reset:
            fi._run(managed, "read-tree", "-m", "-u", new, old)
        raise


def _finish(controller: Any, repository_id: str, managed: Path, row: dict[str, Any], main: str, reason: str, actor: str, path: str) -> dict[str, Any]:
    """``main`` is already the new commit and its ``STARTED`` row has no ``MOVED``: check the kept ref and write ``MOVED`` once."""
    old = row["from"]
    fi._run(managed, "update-ref", fi.KEPT_PREFIX + old, old)
    moved = _audit(controller, MOVED, repository_id, main, reason, {"from": old, "to": main, "started": row["audit_id"], "actor": actor, "reason": reason, "resumed": True}, actor=actor)
    fi._HARDENED(managed, "update-ref", "-d", INCOMING + main, check=False)
    return {"status": "MOVED", "repository_id": repository_id, "path": str(managed), "from": old, "to": main, "kept_ref": fi.KEPT_PREFIX + old, "finished_again": True, "audit_id": moved, "stays": STAYS_WORDS}
