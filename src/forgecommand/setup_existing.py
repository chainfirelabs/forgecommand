"""FC-47g2 (contract D8): what `forgecommand setup wizard` does when a controller was installed on this machine before.

``detect`` only reads.  It looks at the launcher, the user service unit, the release folders, the wizard's resume record and the controller data
folder, and reports what it found and which release the launcher points to.  Anything it cannot read or understand is reported as unknown, and unknown
fails closed: the menu then offers only Delete, Reset, Start over (each shows a plan and asks first) and Exit, never Continue or Upgrade.

``offer`` is the menu, letters alphabetical (FC-49r4d): C Continue (or U Upgrade), D Delete, R Reset (remove the program, keep your data), S Start over, X Exit.  Continue and Upgrade only continue the wizard (its service step re-points the
launcher and the unit with a plan and a yes).  Remove reuses ``setup reset``: the same plan, the same digest, the same apply (FC-49c: it removes the program's release folders
it can prove, and names the data it keeps).  "Remove and start over" (FC-49c2, D12(a)) removes the same and, after its exact ``yes``, SETS THE DATA FOLDER ASIDE: renamed ``<name>-removed_<YYYY-MM-DD_HH-MM-SS>`` in the same
parent, never deleted; the summary names it and prints the command that deletes it later.  "Remove and delete your data" needs the exact word ``delete`` (``yes`` is not enough) and really deletes the folder.
Both are bound to the plan digest (the folder's device and inode); ``setup_reset.apply`` runs the data step last and only when everything else was removed, the service is proven stopped and the folder is still the one shown.
"Remove the program, keep your data" and ``--delete-data`` never touch the data folder (the flag only prints the command, after its own yes).  A run with no terminal never removes anything.
"""
from __future__ import annotations

import datetime
import os
import re
import shlex
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from . import file_names, setup_reset, time_words
from . import setup_wizard as sw
from .errors import ConductorError
from .setup_wizard_steps import _launcher_target, _unit_target, unit_has_path_line

CONTINUE_LABEL = "Continue"
UPGRADE_LABEL = "Upgrade"
REMOVE_LABEL = "Reset"
START_OVER_LABEL = "Start over"
DELETE_LABEL = "Delete"
CHOICES = ("repair", "upgrade", "exit")        # what an answers file may say; "remove" is never taken from a file


@dataclass(frozen=True)
class Existing:
    """What was found.  ``launcher``, ``unit``, ``resume_record`` and ``controller_root`` are ``missing``, ``present`` or ``unknown``."""

    launcher: str = "missing"
    launcher_path: str = ""
    launcher_release: str | None = None      # the release folder name the launcher's interpreter is in
    unit: str = "missing"
    unit_path: str = ""
    unit_starts: str | None = None           # the program the unit's ExecStart runs (the launcher, when it is setup's)
    unit_has_path_line: bool | None = None
    releases: tuple[str, ...] = ()
    unrecorded: tuple[str, ...] = ()         # release folders with no INSTALLED record: an install that never finished, or one moved aside; never an earlier install
    resume_record: str = "missing"
    setup_finished: bool = False             # the resume record says setup finished (the Fleet was activated, or a run ended Complete): a re-run is an earlier install
    controller_root: str = "missing"
    controller_root_path: str = ""
    running_release: str | None = None
    set_asides: tuple[str, ...] = ()         # folders an earlier "start over" renamed beside the data and setup-evidence folders (older and newer names; FC-NOFILE N4)
    unknown: tuple[str, ...] = ()            # plain reasons, one per thing that could not be read or understood

    @property
    def previous_install(self) -> bool:
        """The launcher, the service unit or another release folder is there.  A resume record, the data folder, or only the release folder of the running install are not:
        they are a first run that stopped, or data kept by `setup reset` (the wizard's service step already repairs a missing launcher and unit by itself).
        The record stays after setup finished, so a record that says it finished never hides the menu."""
        others = [name for name in self.releases if name != self.running_release and name not in self.unrecorded]
        if not others and self.resume_record == "present" and not self.setup_finished and self.launcher_release in (None, self.running_release) \
                and self.unit != "unknown" and (self.unit == "missing" or self.unit_starts in (None, self.launcher_path)) and not self.different_release:
            return False        # this release, its own launcher and the resume record of a setup that has not finished: a first run carried on, not an earlier install
        return any(state != "missing" for state in (self.launcher, self.unit)) or bool(others)

    @property
    def different_release(self) -> bool:
        """The launcher points at a release other than the one running (known on both sides)."""
        return self.launcher_release is not None and self.running_release is not None and self.launcher_release != self.running_release

    def options(self) -> list[tuple[str, str, str]]:
        """``(letter, key, label)`` of the choices offered, in the order shown (alphabetical by letter).  With an unknown state, no Continue or Upgrade."""
        first = [("U", "upgrade", UPGRADE_LABEL) if self.different_release else ("C", "repair", CONTINUE_LABEL)] if not self.unknown else []
        rest = [("D", "delete", DELETE_LABEL), ("R", "remove", REMOVE_LABEL), ("S", "start_over", START_OVER_LABEL), ("X", "exit", "Exit")]
        return sorted([*first, *rest])


def _release_of(interpreter: str | None, base: Path) -> str | None:
    """The release folder name when ``interpreter`` is ``<releases>/<name>/venv/bin/python`` (or ``python3``, as older releases wrote it), else None."""
    if not interpreter or not os.path.isabs(interpreter):
        return None
    parts = Path(os.path.normpath(interpreter)).parts
    if not setup_reset.is_release_interpreter(parts, base):
        return None
    name = parts[len(base.parts)]
    return None if name.startswith(".") else name


def _list_releases(base: Path) -> tuple[tuple[str, ...], str | None]:
    try:
        entries = sorted(item.name for item in os.scandir(base) if item.is_dir(follow_symlinks=False) and not item.name.startswith("."))
    except FileNotFoundError:
        return (), None
    except OSError:
        return (), f"the release folders in {base} could not be listed"
    return tuple(entries), None


def _kind(path: Path) -> str:
    """``missing``, ``regular`` or ``other`` (a link, a folder, something unreadable), without following a link."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "other"
    return "regular" if stat.S_ISREG(info.st_mode) else "other"


def _set_asides(roots: list[Path]) -> tuple[str, ...]:
    """Full paths of the set-aside folders beside each of ``roots``: the older ``<name>.removed-YYYY-MM-DD-HHMM`` and the newer ``<name>-removed_YYYY-MM-DD_HH-MM-SS[_n]``.
    Reads names only; a link or a file is not a set-aside folder; a folder that cannot be listed is simply not listed (set-asides are information, never a reason to act)."""
    found: list[str] = []
    for root in roots:
        newer = file_names.set_aside_word(root.name) + "_"
        try:
            entries = sorted(os.scandir(root.parent), key=lambda entry: entry.name)
        except OSError:
            continue
        for entry in entries:
            if not file_names.is_set_aside_name(entry.name) or not (entry.name.startswith(root.name + ".removed-") or entry.name.startswith(newer)):
                continue
            try:
                if entry.is_dir(follow_symlinks=False):
                    found.append(os.path.join(root.parent, entry.name))
            except OSError:
                continue
    return tuple(dict.fromkeys(found))


def detect(env: Mapping[str, str], *, state_root: Path | None = None, python: str | None = None) -> Existing:
    """Read what an earlier install left on this machine.  Never writes, never follows a link, never runs a command."""
    if not env.get("HOME"):
        return Existing(unknown=("HOME is not set, so no earlier install could be looked for",))     # never guess a home folder from the system
    try:
        roots = setup_reset.setup_roots(env)
    except Exception:   # noqa: BLE001 - HOME unusable: nothing can be claimed about this machine
        return Existing(unknown=("the home folder could not be worked out, so no earlier install could be looked for",))
    state = roots["state"] if state_root is None else state_root
    unknown: list[str] = []
    base = roots["releases"]
    running = _release_of(python if python is not None else str(Path(sys.executable)), base)
    releases, problem = _list_releases(base)
    if problem:
        unknown.append(problem)
    unrecorded = tuple(name for name in releases if _kind(base / name / "INSTALLED") != "regular")

    launcher_state, launcher_release, launcher_path = "missing", None, str(roots["launcher"])
    kind, _digest, data = setup_reset.look_bytes(roots["launcher"])
    if kind != "missing":
        launcher_state = "present"
        interpreter = _launcher_target((data or b"").decode("utf-8", "replace")) if kind == "regular" else None
        launcher_release = _release_of(interpreter, base)
        if kind != "regular":
            launcher_state = "unknown"
            unknown.append(f"the launcher {launcher_path} is not a plain file that could be read")
        elif launcher_release is None:
            launcher_state = "unknown"
            unknown.append(f"the launcher {launcher_path} does not name a release folder of this machine")

    unit_state, unit_starts, has_path, unit_path = "missing", None, None, str(roots["unit"])
    kind, _digest, data = setup_reset.look_bytes(roots["unit"])
    if kind != "missing":
        unit_state = "present"
        if kind != "regular":
            unit_state = "unknown"
            unknown.append(f"the service unit {unit_path} is not a plain file that could be read")
        else:
            text = (data or b"").decode("utf-8", "replace")
            unit_starts = _unit_target(text)
            has_path = unit_has_path_line(text)
            if unit_starts is None:
                unit_state = "unknown"
                unknown.append(f"the service unit {unit_path} has no program to start that could be read")

    record_kind = _kind(state / sw.RECORD_NAME)
    record = {"missing": "missing", "regular": "present"}.get(record_kind, "unknown")
    if record == "unknown":
        unknown.append(f"the wizard's resume record in {state} is not a plain file")
    finished = False
    if record == "present":
        try:
            finished = sw.read_record(state).finished
        except (sw.WizardError, ConductorError, OSError, ValueError):
            finished = False        # a record that cannot be read is read as a first run that stopped; the wizard itself says what is wrong with it

    root = roots["controller"]
    root_kind = "missing"
    try:
        os.lstat(root)
        root_kind = "present"
    except FileNotFoundError:
        pass
    except OSError:
        root_kind = "unknown"
        unknown.append(f"the controller data folder {root} could not be read")

    if running is None and (launcher_state != "missing" or unit_state != "missing" or releases):
        unknown.append("which release this program is running from could not be worked out (it is not inside a release folder), so an upgrade cannot be told from a repair")
    return Existing(launcher=launcher_state, launcher_path=launcher_path, launcher_release=launcher_release, unit=unit_state, unit_path=unit_path,
                    unit_starts=unit_starts, unit_has_path_line=has_path, releases=releases, unrecorded=unrecorded, resume_record=record, setup_finished=finished, controller_root=root_kind,
                    controller_root_path=str(root), running_release=running, set_asides=_set_asides([roots["controller"], state]), unknown=tuple(unknown))


def _letters(options: list[tuple[str, str, str]]) -> str:
    letters = [letter for letter, _key, _label in options]
    return ", ".join(letters[:-1]) + " or " + letters[-1] if len(letters) > 1 else letters[0]


DESCRIPTIONS = {         # one short line each: what it does, and what happens to your data
    "repair": "keep everything and check each step again; nothing is written without your yes.",
    "upgrade": "point the launcher and service at this release, after your yes. Data kept.",
    "remove": "remove the program, keep your data. Shows the plan and asks first.",
    "start_over": "remove the program, set your data aside (renamed, never deleted). Asks first.",
    "delete": "remove the program and delete your data. Cannot be undone; you type delete.",
    "exit": "change nothing.",
}


def _describe(session: sw.Session, found: Existing) -> None:
    say = session.say
    say("An earlier ForgeCommand install was found on this machine. Nothing has been changed.")
    say(f"  launcher:           {found.launcher} ({found.launcher_path})" + (f", release {sw.clean(found.launcher_release)}" if found.launcher_release else ""))
    say(f"  service unit:       {found.unit} ({found.unit_path})" + ("; it has no PATH line" if found.unit_has_path_line is False else ""))
    names = [sw.clean(name) for name in found.releases]
    launcher_uses = sw.clean(found.launcher_release) if found.launcher_release else "not known"
    this_one = sw.clean(found.running_release) if found.running_release else "not known"
    if len(names) <= 3:
        say(f"  release folders:    {', '.join(names) or 'none'}")
    else:
        say(f"  release folders:    {len(names)} (the launcher uses {launcher_uses}; this installer is {this_one})")
    say(f"  this installer's release: {this_one}")
    say(f"  resume record:      {found.resume_record}")
    say(f"  controller folder:  {found.controller_root} ({found.controller_root_path}); your data; only the two data choices below touch it, each after its own confirmation")
    if found.set_asides:
        say("  set aside earlier:  " + "; ".join(sw.clean(path) for path in found.set_asides) + " (renamed by an earlier start over, never deleted; they are yours to keep or delete)")
    if found.unknown:
        say("Some of this could not be read or understood, so Continue and Upgrade are not offered (unknown is never guessed):")
        for reason in found.unknown:
            say(f"  - {sw.clean(reason)}")
    say()
    look = session.look
    for letter, key, label in found.options():
        say(f"  {look.choice(letter)}  {label}: {DESCRIPTIONS[key]}")


def _left_in_place(session: sw.Session, found: Existing) -> None:
    """On Exit: say once that this installer's own release folder stays when the launcher uses another release.  Nothing is deleted here."""
    if not found.running_release or found.running_release == found.launcher_release:
        return
    try:
        folder = setup_reset.setup_roots(session.runner.environment)["releases"] / found.running_release
    except Exception:   # noqa: BLE001 - the note is a courtesy; the exit does not depend on it
        return
    session.say(f"This installer's release folder {sw.clean(folder)} was left in place: Exit changes nothing. Nothing uses it, so you can delete that folder if you do not plan to run this installer again.")


def _stopped(session: sw.Session, why: str, code: int, *, changed: bool = False, incomplete: bool = True) -> int:
    session.say()
    session.say(session.look.line("Stopped", why + ("" if changed else " Nothing was changed.")))
    if incomplete:
        session.say(session.look.line("Not complete", "setup is not complete."))
    return code


def _non_interactive(session: sw.Session, found: Existing, options: list[tuple[str, str, str]]) -> int | None:
    offered = {key for _letter, key, _label in options} - {"remove", "start_over", "delete"}     # a removal is never taken from an answers file, even one built in code
    choice = session.answers.existing_install if session.answers is not None else None
    how = ('put "existing_install": "repair" (or "upgrade", or "exit") in the answers file and run with --answers FILE; '
           "Remove is only offered at a terminal")
    if choice is None:
        return _stopped(session, f"This run cannot ask which you want, so it did not choose for you. To choose, {how}.", sw.EXIT_NOT_COMPLETE)
    if choice == "exit":
        _left_in_place(session, found)
        return _stopped(session, 'The answers file says "exit".', sw.EXIT_NOT_COMPLETE)
    if choice not in offered:
        return _stopped(session, f'The answers file says "{choice}", but this machine offers only {", ".join(sorted(offered))}'
                                 f"{' (unknown state is never guessed; see above)' if found.unknown else ''}.", sw.EXIT_NOT_COMPLETE)
    session.existing_choice = choice if choice in ("repair", "upgrade") else None
    session.say(f'The answers file says "{choice}", so the wizard continues; every step is checked again and nothing changes without your confirmation.')
    return None


def confirm_recent_finish(session: sw.Session) -> int | None:
    """R20-RECENT-RUN-CONFIRM: at a terminal, when the setup record's last run finished a short while ago, ask once before setup starts again.

    None: carry on; an int: the wizard's exit code.  Nothing is changed by any answer that ends the run.  No (Enter, or anything but y or yes) says that Exit was chosen and exits with the not-complete
    code, without the menu Exit's "setup is not complete" line, because setup did finish.  Ctrl-C and the end of input end the run as they do at the menu, with that line.
    A run with an answers file or without a terminal is never asked, and a record that cannot be read is not a finished run (the run says what is wrong with it)."""
    if session.answers is not None or not session.interactive:
        return None
    try:
        record = sw.read_record(session.state_root)
    except (sw.WizardError, ConductorError, OSError, ValueError):
        return None
    finished = record.recent_finish(session.clock())
    if finished is None:
        return None
    fleet = f" (Fleet {sw.clean(record.last_qualified_fleet)} qualified)" if record.last_qualified_fleet else ""
    try:
        reply = session.ask(f"Setup finished at {time_words.words(finished, now=session.clock()).removeprefix('Today ')}{fleet}. Start setup again? [y/N] ").strip().lower()
    except KeyboardInterrupt:
        return _stopped(session, "You pressed Ctrl-C.", sw.EXIT_INTERRUPTED)
    except EOFError:
        return _stopped(session, "Input ended.", sw.EXIT_NOT_COMPLETE)
    if reply in ("y", "yes"):
        return None
    _left_in_place(session, detect(session.runner.environment, state_root=session.state_root))
    return _stopped(session, "You chose Exit.", sw.EXIT_NOT_COMPLETE, incomplete=False)


def offer(session: sw.Session, *, resume_requested: bool = False, delete_data: bool = False,
          service_runner: Any = None) -> int | None:
    """Show the menu when an earlier install is there.  None: carry on with the wizard; an int: the wizard's exit code (0 after "Remove" succeeds: that run ends)."""
    env = session.runner.environment
    found = detect(env, state_root=session.state_root)
    if not found.previous_install or (resume_requested and not env.get(sw.INSTALLER_VARIABLE)):
        return None
    _describe(session, found)
    options = found.options()
    if session.answers is not None or not session.interactive:
        return _non_interactive(session, found, options)
    prompt = f"Type {_letters(options)}: "
    while True:
        try:
            reply = session.ask(prompt).strip().upper()
        except KeyboardInterrupt:
            return _stopped(session, "You pressed Ctrl-C.", sw.EXIT_INTERRUPTED)
        except EOFError:
            return _stopped(session, "Input ended.", sw.EXIT_NOT_COMPLETE)
        chosen = next((key for letter, key, _label in options if reply == letter), None)
        if chosen is None:
            prompt = f"Please type {_letters(options)}: "
            continue
        if chosen == "exit":
            _left_in_place(session, found)
            return _stopped(session, "You chose Exit.", sw.EXIT_NOT_COMPLETE)
        if chosen in ("repair", "upgrade"):
            session.existing_choice = chosen
            session.say(f"Carrying on ({chosen}). Every step is checked again, and nothing is written without your confirmation.")
            return None
        try:
            done = _remove(session, env, {"start_over": "set_aside", "delete": "delete"}.get(chosen, "keep"), delete_data and chosen == "remove", service_runner)
        except KeyboardInterrupt:
            return _stopped(session, "You pressed Ctrl-C.", sw.EXIT_INTERRUPTED)
        except EOFError:
            return _stopped(session, "Input ended.", sw.EXIT_NOT_COMPLETE)
        if done == "again":
            prompt = f"Type {_letters(options)}: "
            continue
        return done


def _show_plan(session: sw.Session, plan: dict[str, Any]) -> None:
    session.say()
    session.say("This is what `setup reset` would do (the same plan, field by field):")
    gone = 0
    for entry in plan["entries"]:
        if setup_reset.is_recorded_gone(entry):
            gone += 1       # display only: counted in one line below; the plan and its digest still hold every row
            continue
        session.say(f"  {entry['action']}  {sw.clean(entry['what'])}")
        session.say(f"    path:   {sw.clean(entry['path'])}")
        session.say(f"    why:    {sw.clean(entry['reason'])}")
        for line in setup_reset.annotation_lines(entry):
            session.say(f"    {sw.clean(line)}")
    if gone:
        session.say(f"  {setup_reset.gone_line(gone, 'Run `forgecommand setup reset --plan --verbose` to list them.')}")
    session.say(f"  digest: {plan['digest']}")
    session.say(f"  {sw.clean(plan['data_kept'])}")


def _clear_record(session: sw.Session) -> None:
    for name in (sw.RECORD_NAME, sw.RECORD_NAME + sw.DIGEST_NOTE_SUFFIX):
        try:
            (session.state_root / name).unlink(missing_ok=True)
        except OSError:
            raise sw.WizardError(f"The resume record in {session.state_root} could not be removed. Check that you can write there.") from None
    session.resume = None


def _print_result(session: sw.Session, result: dict[str, Any]) -> None:
    for path in result["removed"]:
        session.say(f"  removed: {sw.clean(path)}")
    for problem in result["problems"]:
        session.say(f"  problem: {sw.clean(problem)}")
    data = result.get("data") or {}
    if data.get("set_aside_to"):
        session.say(f"  set aside: your data folder {sw.clean(result['data_from'])} is now {sw.clean(data['set_aside_to'])} (renamed, not deleted)")
        session.say(f"  To delete it later (this cannot be undone), run: {sw.clean(data['delete_command'])}")
    elif data.get("mode") == "delete" and data.get("done"):
        session.say(f"  deleted: your data folder {sw.clean(result['data_from'])}")
    state = result.get("state") or {}
    if state.get("set_aside_to"):
        session.say(f"  set aside: your setup evidence folder {sw.clean(result['state_from'])} is now {sw.clean(state['set_aside_to'])} (renamed, not deleted; it holds plans, journals and apply records)")
    for item in result["kept_data"]:
        session.say(f"  kept: {sw.clean(item['path'])} ({sw.clean(item['what'])})")
    for line in setup_reset.hand_lines(result["delete_by_hand"]):
        session.say(f"  {sw.clean(line)}")


def _remove(session: sw.Session, env: Mapping[str, str], data: str, show_command: bool, runner: Any) -> int | str | None:
    """Remove.  ``data`` is ``keep``, ``set_aside`` or ``delete`` (what happens to the controller data folder).  Returns "again" (back to the menu, nothing removed) or an exit code
    (0 once removed: the run ends)."""
    runner = runner or setup_reset.run_systemctl
    environment = dict(env)
    try:
        plan = setup_reset.build_plan(environment, False, runner, data)
    except ConductorError as exc:
        session.say(f"The removal plan could not be made, so nothing was changed: {sw.clean(exc)}")
        return "again"
    _show_plan(session, plan)
    if not any(entry["action"] == "REMOVE" for entry in plan["entries"]):
        session.say("Nothing in this plan is marked REMOVE, so there is nothing for the wizard to remove. Read the reasons above, then choose again.")
        return "again"
    root = str(setup_reset.setup_roots(environment)["controller"])
    entry = next((item for item in plan["entries"] if item["path"] == root), None)
    if data != "keep" and (entry is None or entry["action"] not in setup_reset.DATA_ACTIONS.values()):
        session.say(f"Your data folder cannot be {'set aside' if data == 'set_aside' else 'deleted'}: {sw.clean(entry['reason'] if entry else 'it was not found')}. "
                    "Nothing was changed, because removing the program and leaving old data behind would not be the fresh start you asked for. "
                    f"Choose again ({REMOVE_LABEL} still works).")
        return "again"
    if data == "delete":
        session.say(f"Your data folder {sw.clean(root)} will be DELETED after the program is removed. This cannot be undone.")
        reply = session.ask("Type the word delete to remove exactly the items marked REMOVE above and delete your data folder, or anything else to go back: ", mark=True)
        if reply != "delete":
            session.say("That was not the exact word delete, so nothing was removed and your data was not touched.")
            return "again"
    else:
        tail = " and then set your data folder and setup evidence aside (renamed, not deleted)" if data == "set_aside" else " (your data folder and setup evidence are kept)"
        if not session.ask_yes_no(f"Type yes to remove exactly the items marked REMOVE above{tail}, or no to go back: ", exact=True):
            session.say("You did not say yes, so nothing was removed.")
            return "again"
    try:
        current = setup_reset.build_plan(environment, False, runner, data)
    except ConductorError as exc:
        session.say(f"The plan was checked again and could not be made, so nothing was removed: {sw.clean(exc)}")
        return "again"
    if current["digest"] != plan["digest"]:
        session.say("Something on this machine changed after the plan was shown, so nothing was removed. Choose again to read the new plan.")
        return "again"
    kept = sw.clean(plan["data_kept"])      # everything the ending needs is read before apply(): the running release may be gone afterwards
    result = setup_reset.apply(environment, plan, runner)
    result["data_from"] = root
    result["state_from"] = str(setup_reset.setup_roots(environment)["state"])
    _print_result(session, result)
    if result["problems"]:
        return _stopped(session, "Some items were not removed (see the problems above); fix the cause, then run the wizard again.", sw.EXIT_NOT_COMPLETE, changed=True)
    _clear_record(session)
    if data == "delete":
        kept = delete_closing(result, root, offer_leftovers(session, environment))
    if show_command and data == "keep":
        _offer_data_command(session, environment, runner)
    session.say()
    session.say(kept)
    session.say("Start again with `./install.sh` from the folder you installed from (or `./install.sh --bundle \"<path-to-bundle>\" --expected-sha256 \"<digest>\"`)")
    return sw.EXIT_COMPLETE


def leftovers(env: Mapping[str, str]) -> list[tuple[Path, str]]:
    """The product's own folders a full Delete leaves behind, each with what it is: the setup evidence folder, the worker state folder a machine enrollment wrote (only when its
    ``worker.json`` marker is a plain file), and the folders an earlier Start over set aside (exact product names, never a loose match).  Display and offer only; nothing here is in the plan."""
    roots = setup_reset.setup_roots(env)
    found: list[tuple[Path, str]] = []
    evidence = roots["state"] / "setup"
    if _plain_kind(evidence) == "directory":
        found.append((evidence, "the setup evidence (plans, journals and apply records)"))
    worker = Path(env.get("HOME") or "") / setup_reset.WORKER_STATE_DEFAULT
    if worker.is_absolute() and _plain_kind(worker / setup_reset.WORKER_STATE_MARKER) == "regular" and not os.path.islink(worker):
        found.append((worker, "the worker state folder (identity, ledger and jobs a machine enrollment wrote)"))
    for text in _set_asides([roots["controller"], roots["state"]]):
        found.append((Path(text), "a folder an earlier Start over set aside"))
    seen: set[Path] = set()
    return [item for item in found if not (item[0] in seen or seen.add(item[0]))]


# Issue 211: the exact names setup wrote straight into its state folder (beside the ``setup`` evidence folder), the desktop notification state, and the empty folders and the
# older worker unit a Delete leaves.  They follow the rule for the setup evidence: listed with what each is, removed only after the one yes, never part of the plan.
STATE_FILE_NAMES = ("setup-profile.json", "setup-inspection.json", "setup-plan.json", "setup-service-plan.json", "setup-upgrade-plan.json")
STATE_FILE_PREFIXES = (("activation-plan-", "a Fleet activation plan"), ("fleet-", "a Fleet plan"))
# The Kubernetes setup keeps its records in a folder of its own under the state folder, and its restore in another.  The names are the ones setup_kubernetes, setup_kubernetes_restore
# and setup_wizard write (a test compares them); this module does not import those, because the Kubernetes setup reads no controller code and this one needs none of theirs.
KUBERNETES_RECORD_FOLDERS = (
    ("kubernetes", ("values.yaml", "values.carried.yaml", "values.upgrade.yaml", "repair-pending.json", "release-stamp.json", "wizard.json", "wizard.json.sha256"),
     "the Kubernetes setup records (saved values, repair note and release stamp)"),
    ("kubernetes-restore", ("handover.json", "restored-claim.json", "restored-values.json", "restore-job.log", "restore-job-values.json", "restore-job.yaml"),
     "the Kubernetes restore records (hand-over note, restored values and restore job)"),
)
NOTIFICATION_FOLDER = "notifications"
NOTIFICATION_FILES = (("desktop-v1.json", "the desktop notification state"), (".desktop-v1.lock", "the lock for the desktop notification state"))
WORKER_UNIT_GLOB = "forgecommand-worker-*.service"
# The worker installer (install.sh --worker) keeps its releases in <data home>/forgecommand-worker/<release>; no Python constant names it, so it is named once here, and the release name
# form is the one install.sh accepts.
WORKER_PRODUCT_DIRECTORY = "forgecommand-worker"
_RELEASE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")


def leftover_items(env: Mapping[str, str]) -> list[tuple[Path, str, str]]:
    """``(path, what it is, how it goes)`` for everything a full Delete can still offer; ``how`` is ``tree`` (a product folder), ``file`` or ``empty`` (a folder removed only when
    everything in it is also going).  Children come before the folders that hold them.  Names only: a link, a file with another name and a folder with other things in it are not here."""
    roots = setup_reset.setup_roots(env)
    state = roots["state"]
    items: list[tuple[Path, str, str]] = [(path, what, "tree") for path, what in leftovers(env)]
    going: set[Path] = {path for path, _what, _how in items}

    def add(path: Path, what: str, how: str) -> None:
        if path not in going:
            going.add(path)
            items.append((path, what, how))

    def would_be_empty(folder: Path) -> bool:
        try:
            return all(folder / name in going for name in os.listdir(folder))
        except OSError:
            return False

    if _plain_kind(state) == "directory":
        for name in _listing(state):
            what = "a plan or record setup wrote" if name in STATE_FILE_NAMES else next((text for prefix, text in STATE_FILE_PREFIXES if name.startswith(prefix) and name.endswith(".json")), "")
            if what and _plain_kind(state / name) == "regular":
                add(state / name, what, "file")
        for folder_name, names, what in KUBERNETES_RECORD_FOLDERS:
            records = state / folder_name
            if _plain_kind(records) != "directory":
                continue
            for name in _listing(records):
                kind = what if name in names else "a plan or record setup wrote" if name in STATE_FILE_NAMES else next(
                    (text for prefix, text in STATE_FILE_PREFIXES if name.startswith(prefix) and name.endswith(".json")), "")
                if kind and _plain_kind(records / name) == "regular":
                    add(records / name, kind, "file")
            if would_be_empty(records):
                add(records, f"the empty folder for {what}", "empty")
        folder = state / NOTIFICATION_FOLDER
        if _plain_kind(folder) == "directory":
            for name, what in NOTIFICATION_FILES:
                if _plain_kind(folder / name) == "regular":
                    add(folder / name, what, "file")
            if would_be_empty(folder):
                add(folder, "the empty notification folder", "empty")
    unit_folder = roots["unit"].parent
    units: list[Path] = []
    try:
        units = sorted(path for path in unit_folder.glob(WORKER_UNIT_GLOB) if _plain_kind(path) == "regular")
    except OSError:
        pass
    for unit in units:
        if _worker_unit_enabled(unit_folder, unit.name):
            continue
        install, outside = _worker_install_folder(unit, roots["releases"].parent / WORKER_PRODUCT_DIRECTORY)
        add(unit, "a worker service from an older version, not enabled" + (f"; its install folder {sw.clean(outside)} is not offered because it is outside the product worker folder" if outside else ""), "file")
        if install is not None:
            add(install, "the install folder of that worker service", "tree")
    dropin = roots["unit"].with_name(roots["unit"].name + ".d")
    if _plain_kind(dropin) == "directory" and would_be_empty(dropin):
        add(dropin, "an empty folder for changes to the removed service", "empty")
    if _plain_kind(roots["releases"]) == "directory" and would_be_empty(roots["releases"]):
        add(roots["releases"], "the empty folder the release folders were in", "empty")
    if _plain_kind(state) == "directory" and would_be_empty(state):
        add(state, "the setup state folder, empty once these are removed", "empty")
    return items


def _listing(folder: Path) -> list[str]:
    try:
        return sorted(os.listdir(folder))
    except OSError:
        return []


def _worker_unit_enabled(unit_folder: Path, name: str) -> bool:
    """True when any ``*.wants`` or ``*.requires`` folder beside the unit holds an entry for it (it is enabled), or the folders cannot be read."""
    try:
        for entry in os.listdir(unit_folder):
            if entry.endswith((".wants", ".requires")) and os.path.lexists(unit_folder / entry / name):
                return True
    except OSError:
        return True
    return False


def _in_worker_root(install: Path, root: Path) -> bool:
    """True when ``install`` is one release folder directly in the worker root, by its literal path and by its real path, with a release name the installer writes.  The root itself
    must not be a link, so a link cannot carry the check to another folder."""
    if install.parent != root or not _RELEASE_NAME.fullmatch(install.name) or ".." in install.name or os.path.islink(root) or os.path.islink(install):
        return False
    return os.path.realpath(install) == os.path.join(os.path.realpath(root), install.name)


def _worker_install_folder(unit: Path, root: Path) -> tuple[Path | None, Path | None]:
    """``(folder, outside)`` for the install folder a worker unit starts from (``<folder>/venv/bin/forgecommand-worker``).  ``folder`` is set only when it holds an INSTALLED record and
    sits directly in the worker release folder ``root``; ``outside`` is set when such a folder exists but is somewhere else, so the listing can say why it is not offered."""
    try:
        with open(unit, encoding="utf-8") as handle:
            text = handle.read(65536)
    except (OSError, UnicodeDecodeError):
        return None, None
    for line in text.splitlines():
        if line.startswith("ExecStart="):
            words = line[len("ExecStart="):].split()
            program = Path(words[0]) if words else Path("")
            if program.is_absolute() and program.name == "forgecommand-worker" and program.parent.name == "bin" and program.parent.parent.name == "venv":
                install = program.parent.parent.parent
                if _plain_kind(install) == "directory" and _plain_kind(install / "INSTALLED") == "regular" and not os.path.islink(install):
                    return (install, None) if _in_worker_root(install, root) else (None, install)
            return None, None
    return None, None


def _file_facts(path: Path) -> str:
    try:
        info = os.lstat(path)
    except OSError:
        return "its size and date could not be read"
    return f"{setup_reset.size_words(info.st_size)}, changed {datetime.date.fromtimestamp(info.st_mtime).isoformat()}"


def _plain_kind(path: Path) -> str:
    try:
        info = os.lstat(path)
    except OSError:
        return "missing"
    return "regular" if stat.S_ISREG(info.st_mode) else "directory" if stat.S_ISDIR(info.st_mode) else "other"


def offer_leftovers(session: sw.Session, env: Mapping[str, str]) -> list[Path]:
    """After a Delete that worked: name the product's other folders and files, with size and date, and ask once whether to remove all of them (default keep).  No terminal: print the
    commands.  Returns the paths that were removed, so the closing words can follow what happened."""
    items = [item for item in leftover_items(env) if os.path.lexists(item[0])]
    removed: list[Path] = []
    if not items:
        return removed
    roots = setup_reset.setup_roots(env)
    protected = [roots["controller"]]
    session.say()
    session.say("ForgeCommand also made these folders and files. Deleting your data did not remove them:")
    for path, what, how in items:
        facts = _file_facts(path) if how == "file" else setup_reset.facts_line(path)
        session.say(f"  {sw.clean(path)}  ({what}; {facts})")
    try:
        reply = session.ask("Type yes to remove all of these (this cannot be undone), or anything else to keep them: ", mark=True)
    except (EOFError, KeyboardInterrupt):
        session.say("No answer was given, so nothing more was removed. To remove them yourself, run:")
        for path, _what, how in items:
            command = {"file": "rm -f --", "empty": "rmdir --"}.get(how, "rm -rf --one-file-system --")
            session.say(f"  {command} {shlex.quote(str(path))}")
        return removed
    if reply != "yes":
        session.say("You did not say yes, so these folders and files were kept.")
        return removed
    for path, _what, how in items:
        why = (setup_reset.remove_leftover_file(path) if how == "file" else setup_reset.remove_empty_leftover(path) if how == "empty"
               else setup_reset.remove_leftover(path, protected))
        if why:
            session.say(f"  problem: {sw.clean(path)} was kept, because {sw.clean(why)}")
        else:
            removed.append(path)
            session.say(f"  removed: {sw.clean(path)}")
    return removed


def delete_closing(result: Mapping[str, Any], root: str, removed: list[Path]) -> str:
    """The last words after a Delete, written from what happened: the data folder, and the setup evidence only when it was there."""
    evidence = Path(str(result.get("state_from") or "")) / "setup"
    data = f"Your data folder {sw.clean(root)} was deleted." if result["data"]["done"] else f"Your data folder {sw.clean(root)} was not deleted."
    if evidence in removed:
        note = f" The setup evidence {sw.clean(evidence)} was removed."
    elif os.path.lexists(evidence):
        note = f" The setup evidence {sw.clean(evidence)} is kept."
    else:
        note = ""
    return data + note + " Repositories outside that folder were not touched."


def _offer_data_command(session: sw.Session, env: Mapping[str, str], runner: Any) -> None:
    """With --delete-data: name the data folder and print (never run) the command that deletes it, after its own yes."""
    try:
        plan = setup_reset.build_plan(dict(env), True, runner)
    except ConductorError as exc:
        session.say(f"The data folder could not be named: {sw.clean(exc)}")
        return
    if any(item["action"] == "REMOVE" for item in plan["entries"]):
        session.say("Something on this machine changed after the removal, so the command that deletes your data folder is not shown, and nothing more was removed. Run the wizard again and read the new plan.")
        return
    entry = next((item for item in plan["entries"] if item.get("delete_data")), None)
    if entry is None or "folder" not in entry:
        session.say("Your data folder is not named: " + sw.clean(entry["reason"] if entry else "it could not be found") + ". It was not touched.")
        return
    session.say(f"Your data folder is {sw.clean(entry['path'])} (database, configuration, repositories, Git data, worker results). The wizard never deletes it.")
    if not session.ask_yes_no("Type yes to be shown the command that deletes it (this only prints it; you run it yourself, and it cannot be undone), or no to skip: ", exact=True):
        session.say("Not shown. Your data was not touched.")
        return
    # Print only: apply() is never called on this plan, so nothing is removed on the strength of this yes.
    roots = setup_reset.setup_roots(dict(env))
    unsafe = setup_reset.delete_unsafe(dict(env), roots)
    if not unsafe and setup_reset.look_path(roots["unit"])[0] != "missing":
        unsafe = "the background service unit file is still there, so the service is not proven stopped"
    if unsafe or Path(entry["path"]) != roots["controller"]:
        session.say(f"The command is not shown because the data folder is not safe to name now ({sw.clean(unsafe or 'it is not the controller data folder of this machine')}). Your data was not touched.")
        return
    for line in setup_reset.hand_lines([setup_reset.snapshot_entry(entry, Path(entry["path"]))]):
        session.say(f"  {sw.clean(line)}")
