"""The setup wizard's step engine (FC-41.1b): steps, a plain look, a resume record and an answers file.

Standard library only, and it imports nothing from the controller, so ``forgecommand setup wizard`` runs before any controller or database
code is loaded.  The engine knows nothing about what a step does; the real steps come in later slices and register through ``default_steps``.

Rules the engine keeps, whatever the steps are:

* A step's *fact check* is read live every time.  The resume record is a cursor ("you stopped here"), never proof that a step is done.
* A step changes things only by running the installed ``forgecommand`` as an argument list (never a shell).  A command with no plan of its
  own runs with the person's terminal passed through and without ``--yes``, so its own confirmation is the one answered.  The only
  confirmation flag the engine ever adds is ``--confirm DIGEST``, with the plan digest the step supplies.
* A secret is never a step input: it is not in a digest, a record, a retry state, an exception message or the screen.  A step that needs
  one asks for it at a hidden prompt and feeds it to a child on that child's standard input only.
* The record and the answers file are untrusted input: size-limited, schema-checked, refused if writable by other users.
"""
from __future__ import annotations

import codecs
import fcntl
import getpass
import hashlib
import json
import locale
import os
import pty
import re
import select
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import termios
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, TextIO

from .terminal_input import discard_typed_ahead, read_edited_line

PHASES: tuple[str, ...] = (
    "prerequisites",
    "install and configure",
    "service and readiness",
    "models",
    "Fleet and qualification and activation",
)
SKIP_STEP = "agent-program"        # P3a: the answers-file entry that holds the skip
SKIP_KEY = "skip_agent_program"
RESUME_COMMAND = "forgecommand setup wizard --resume"
RECORD_NAME = "wizard.json"
DIGEST_NOTE_SUFFIX = ".sha256"     # the note beside the record that `setup reset` checks (see write_record)
RECORD_MAX_BYTES = 16 * 1024
RECENT_FINISH = timedelta(minutes=30)      # R20-RECENT-RUN-CONFIRM: a run that finished this recently is confirmed before setup starts again at a terminal
ANSWERS_MAX_BYTES = 64 * 1024
CHILD_OUTPUT_LIMIT = 64 * 1024
SHOWN_OUTPUT_LIMIT = 2000
COMMAND_TIMEOUT_SECONDS = 600
SCHEMA_VERSION = "1.0"
EXIT_COMPLETE = 0
EXIT_NOT_COMPLETE = 1
EXIT_EXCEPT_AGENT_TOOL = 3      # P3a: every step that does not need the agent tool is done, and the ones that do were skipped on purpose (answers file); never Complete
EXIT_INTERRUPTED = 130
INSTALLER_VARIABLE = "FORGECOMMAND_INSTALLER"
LAUNCHER_NAME = "forgecommand"

_NAME = re.compile(r"[a-z][a-z0-9-]{0,47}")
NAMED_CONFIRM_KEYS = ("confirm_connection", "confirm_assignment")    # an answers file confirms adding a connection / a job assignment only by naming the exact connection id
ANSWERS_FILE_REASON = "confirmed by answers file"                      # the reason stored in the settings history for such a change
_MAX_NAMED_CONFIRM = 8
_INPUT_KEY = re.compile(r"[a-z][a-z0-9_]{0,47}")
# one yes for one change to one named model server (FC-41.1g R1), and one answer per model server for the qualification step when several are qualified (R4); nothing else takes an "@"
_SERVER_CONFIRM_KEY = re.compile(r"(?:confirm_(?:endpoint|connection|telemetry|qualification)|service_unit|system_service|telemetry_machine)@[a-z0-9][a-z0-9.-]{0,62}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
# FC-41.4 (D3, r1-S2): the host actions the Kubernetes install's host half knows by name.  A step in the pod picks one of these; it never supplies a command.
HOST_ACTIONS = ("restart", "import-repository", "reconfigure", "agent-program")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_SECRET_WORDS = ("secret", "token", "password", "passphrase", "credential", "apikey")
_MAX_STEPS = 64
_MAX_INPUTS = 40
MAX_STEP_INPUTS = _MAX_INPUTS      # how many answers one step may take from an answers file
_MAX_TEXT = 512


class WizardError(Exception):
    """A plain-language refusal.  The message is written by this module and never carries a file's contents or a secret."""


class AnswerRefused(WizardError):
    """A step failed because an answer the person typed was refused.  Running the step again with the same answer fails the same way, so the failure menu's retry asks the question again."""


class NeedsInteractive(Exception):
    """Raised by a step that cannot go on in answers mode; the run stops there with the interactive command to continue.
    ``commands`` are printed after the words, as a code block, beside the resume command."""

    def __init__(self, message: str = "", commands: Sequence[str] = ()) -> None:
        super().__init__(message)
        self.commands = tuple(commands)


class Secret:
    """A value that never prints, pickles, copies or compares equal to text.  Only ``CommandRunner`` reads it, to feed a child's stdin."""

    __slots__ = ("_value",)
    _value: str

    def __init__(self, value: str) -> None:
        object.__setattr__(self, "_value", value)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("a secret cannot be changed")

    def __repr__(self) -> str:
        return "[secret]"

    __str__ = __repr__

    def __reduce__(self) -> Any:
        raise TypeError("a secret cannot be copied or saved")

    def __copy__(self) -> Any:
        raise TypeError("a secret cannot be copied or saved")

    def __deepcopy__(self, memo: object) -> Any:
        raise TypeError("a secret cannot be copied or saved")

    def reveal_to_child(self) -> str:
        """For ``CommandRunner`` only: the text to write on a child's standard input."""
        return str(self._value)


@dataclass(frozen=True)
class FactResult:
    """What a step's fact check found, read live: done or not, and a plain reason either way."""

    done: bool
    reason: str
    nothing_found: bool = False      # done because there is nothing to keep (an optional part the person did not choose): no keep or change question (FC-49j1b)
    plain: bool = False              # a not-done reason that stands alone: no "done when you stopped" lead-in, because the person did not stop at this step (a new Fleet was just made)
    several: bool = False            # the keep or change question is about more than one found item, so it says "them", not "it"


@dataclass(frozen=True)
class CommandOutcome:
    """A finished child command.  ``withheld`` means its output was not kept because it echoed a secret."""

    code: int
    stdout: str
    stderr: str
    data: Any
    withheld: bool = False


@dataclass(frozen=True)
class Step:
    """One unit of setup.

    ``check`` reads the fact live (never from the record).  ``act`` changes things, only through the context's command helpers.
    ``confirm`` is the sentence the person must say yes to on the wizard's own screen (and the explicit ``true`` an answers file needs);
    ``never_in_answers`` marks a step that only a person at a terminal may run (cloud on, activation).
    ``keep_or_change`` (FC-49j) names the answers that make up a value the person owns: when the check finds the step already done and none of them was given in this
    run, a person at a terminal is shown what was found and asks keep or change (no terminal: it is reused and said so).  ``change`` makes room for the new value
    (it may retire the old one, only through a plan and a yes) and returns False when the person kept it after all.
    """

    name: str
    title: str
    phase: str
    check: Callable[[StepContext], FactResult]
    act: Callable[[StepContext], None]
    confirm: str | None = None
    never_in_answers: bool = False
    keep_or_change: tuple[str, ...] = ()
    change: Callable[[StepContext], bool] | None = None
    asks_questions: bool = True             # False for a step that only reads a fact and asks nothing (a prerequisite): its failure menu then has no "change the answer"
    needs_agent_program: bool = False       # P3a: the step needs the agent tool (it checks, qualifies or activates it); an answers file's skip_agent_program skips it
    change_after_failure: Callable[[StepContext], bool] | None = None      # "change the answer" in the failure menu runs this (it asks the step's own name question); else the answers are cleared


def default_steps() -> tuple[Step, ...]:
    """The steps a real ``forgecommand setup wizard`` runs; each slice adds its own here (so far: the prerequisites, install and configure, the service, the local model server and connection, and the Fleet and its qualification)."""
    from .setup_wizard_steps import fleet_steps, prerequisite_steps, registered_model_steps
    from .setup_wizard_steps import api_listener_steps, install_steps
    return (*prerequisite_steps(), *install_steps(), *api_listener_steps(), *registered_model_steps(), *fleet_steps())


def ordered_steps(steps: Sequence[Step]) -> list[Step]:
    """Validate and order steps: by phase (the fixed order of ``PHASES``), then by registration."""
    seen: set[str] = set()
    for step in steps:
        if not _NAME.fullmatch(step.name):
            raise ValueError(f"step name {step.name!r} must be lower-case letters, digits and hyphens")
        if step.name in seen:
            raise ValueError(f"step {step.name!r} is registered twice")
        if step.phase not in PHASES:
            raise ValueError(f"step {step.name!r} has unknown phase {step.phase!r}")
        seen.add(step.name)
    if len(steps) > _MAX_STEPS:
        raise ValueError("too many steps")
    return sorted(steps, key=lambda step: PHASES.index(step.phase))     # sorted() is stable: registration order within a phase


_DOCTOR_AGAIN = re.compile(r"(?:,\s*then run|\s*Then run|\s*Once the pod has one, run) `forgecommand doctor --prerequisites[^`]*` again\.")
_FULL_PATH = re.compile(r"(?:or )?give (its|another file)( full path)? with `--agent-program /full/path`")


def wizard_words(text: str) -> str:
    """The prerequisite check's fix in the wizard's own words: the wizard is not the `doctor` command, and `forgecommand` may not be on PATH yet, so the way
    on is the retry choice (or the change-the-answer choice for a different program), never a command to run again."""
    text = _FULL_PATH.sub(lambda found: "or choose C (change the answer) to give " + ("its full path" if found.group(1) == "its" else "another file"), text)
    text = text.replace("then choose retry.", "then choose R (retry).")
    removed = _DOCTOR_AGAIN.sub(lambda found: "." if found.group(0).startswith(",") else "", text)
    return removed if removed == text else removed.rstrip() + " When that is done, choose R (retry)."


def clean(text: object) -> str:
    """Drop every control character, so no escape sequence from a step or a child reaches the screen. It never cuts the text: a long line comes back whole."""
    return _CONTROL.sub("", str(text))


# ----------------------------------------------------------------------------- the look


_SGR = re.compile(r"\x1b\[[0-9;]*m")
# Any whole escape sequence a command may print (colour, cursor, screen, title and string sequences, and one cut off at the end of a read).
_ESCAPE_SEQUENCE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*(?:[@-~]|$)|(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)"
                              r"|\x1b[PX^_][^\x1b]*(?:\x1b\\|$)|\x1b[ -/]*(?:[0-~]|$)")
_LOGGED_NOTE = "(Full result logged to "
DEFAULT_WIDTH = 78                  # the whole framed line, borders included, when the terminal width is unknown
MIN_WIDTH, MAX_WIDTH = 60, 120      # the frame follows the terminal between these
PIN_MIN_ROWS = 12                   # the header is pinned only on a terminal at least this tall
FLAME = "▲ "                        # one per completed step: a triangle every terminal font has, plus a space (a slot is two columns)
FLAME_EMOJI = "\U0001F525"          # the option (FORGECOMMAND_SETUP_EMOJI=1): the fire emoji, two columns wide
EMOJI_VARIABLE = "FORGECOMMAND_SETUP_EMOJI"
_COMMAND_LINE = re.compile(r"(?:^ *|\b[Rr]uns?:? )(?P<cmd>forgecommand|systemctl|sudo) ")       # a line that is, or says "run:" and then is, a command

# The dashboard tokens (templates/dashboard.css) as 24-bit colour, and the 16-colour fall-back (SGR code).  Colour only adds to the words.
_TRUE = {"primary": (247, 148, 29), "ember": (139, 45, 26), "ok": (95, 191, 133), "warn": (229, 200, 74), "bad": (238, 122, 85),
         "text": (249, 250, 251), "dim": (156, 163, 175)}
_SIXTEEN = {"primary": "1;33", "ember": "31", "ok": "32", "warn": "33", "bad": "1;31", "text": "37", "dim": "2;37"}
# state word -> (shown word, role).  Every state is a word in both looks.
_STATES = {"Done": ("DONE", "ok"), "Not done": ("NOT DONE", "warn"), "Failed": ("FAILED", "bad"), "Stopped": ("STOPPED", "bad"),
           "Needs you": ("NEEDS YOU", "warn"), "Complete": ("COMPLETE", "ok"), "Not complete": ("NOT COMPLETE", "warn"),
           "Skipped": ("SKIPPED", "warn"), "Changed": ("CHANGED", "warn"), "Asking again": ("ASKING AGAIN", "warn"),
           "Set up except the agent tool": ("SET UP EXCEPT AGENT TOOL", "warn")}


@dataclass(frozen=True)
class Look:
    """Two looks over one engine.  Plain has no escape byte and no box art.  Styled is the approved theme: a one-line header, a
    double-line panel per step, bracketed states, ``<R>`` keys and ``//`` hints, in 24-bit colour (``truecolor``) or the 16-colour mapping."""

    styled: bool
    truecolor: bool = False
    width: int = DEFAULT_WIDTH      # the whole framed line, borders included
    rows: int = 0                   # terminal height when known (styled terminal only); 0 means unknown
    flame: str = FLAME              # the mark for one completed step; two columns wide
    columns: int = 0                # the terminal's real width when known; 0 means ``width`` (used to count the rows a typed line took)
    colors256: bool = False         # the terminal shows 256 colours (TERM names 256color, or true colour): the warning is orange, else yellow

    @property
    def inner(self) -> int:
        """Text columns inside the frame: ``"║ " + text + " ║"``."""
        return self.width - 4

    @property
    def pinned(self) -> bool:
        """True when the header is held at the top with a scroll region: styled, a terminal of known height, tall enough."""
        return self.styled and self.rows >= PIN_MIN_ROWS

    def paint(self, role: str, text: str, *, bold: bool = False) -> str:
        """``text`` in a token colour (a no-op in the plain look).  Every run closes itself, so a wrapped line never leaks a style."""
        if not self.styled:
            return text
        if self.truecolor:
            red, green, blue = _TRUE[role]
            return f"\x1b[{'1;' if bold else ''}38;2;{red};{green};{blue}m{text}\x1b[0m"
        return f"\x1b[{_SIXTEEN[role]}m{text}\x1b[0m"

    def state(self, word: str) -> str:
        """A state word.  It is always words; colour only adds to it.  Styled: ``[ FAILED ]`` in truecolour, an inverse block in 16-colour."""
        shown = _STATES.get(word)
        if not self.styled or shown is None:
            return word
        text, role = shown
        if self.truecolor:
            return self.paint(role, f"[ {text} ]", bold=True)
        return f"\x1b[1;7;{_SIXTEEN[role].split(';')[-1]}m {text} \x1b[0m"

    def line(self, state_word: str, text: str) -> str:
        """A state and its sentence: ``Failed: reason`` in the plain look, ``[ FAILED ] reason`` in the styled one."""
        return f"{self.state(state_word)} {text}" if self.styled else f"{state_word}: {text}"

    def badge_line(self, state_word: str, text: str) -> str:
        """A state in front of a sentence that goes on from it: ``Changed since you stopped: ...`` plain, ``[ CHANGED ] since you stopped: ...`` styled."""
        return f"{self.state(state_word)} {text}"

    def warning(self, text: str) -> str:
        """A line the person must not miss.  Bold orange (256-colour code 208) on a 256-colour terminal, bold yellow on 16 colours, and in the plain
        look no escape at all, only ``!! `` in front.  Each word is its own coloured run, so a wrapped line never leaks a style."""
        if not self.styled:
            return f"!! {text}"
        code = self._orange_code
        return " ".join(f"\x1b[{code}m{word}\x1b[0m" for word in text.split())

    @property
    def _orange_code(self) -> str:
        return "1;38;5;208" if self.colors256 else "1;33"

    def choice(self, word: str) -> str:
        """A word the person types to choose (a menu letter, ``yes``, ``no``, ``delete``): bold orange when styled (the warning's colour), unchanged when plain.
        A default shown beside a prompt is never passed through here."""
        return f"\x1b[{self._orange_code}m{word}\x1b[0m" if self.styled else word

    def mark_choices(self, prompt: str) -> str:
        """A prompt that says what to type: from its first ``Type `` on, the words yes and no (and the word after ``the word``) are marked with ``choice``.
        Text in square brackets (the default shown, such as ``[keep]`` or ``[no]``) is never marked.  Plain look: unchanged."""
        start = prompt.find("Type ")
        if not self.styled or start < 0:
            return prompt
        head, tail = prompt[:start], prompt[start:]
        pieces = re.split(r"(\[[^\]]*\])", tail)
        marked = []
        for piece in pieces:
            if not piece.startswith("["):
                piece = re.sub(r"\b(yes|no)\b|(?<=the word )delete\b", lambda found: self.choice(found.group(0)), piece)
            marked.append(piece)
        return head + "".join(marked)

    def mark_yes_no(self, question: str) -> str:
        """A question that ends in ``[y/N]`` or ``[Y/n]``: the lowercase letter (the one to type to change the default) is marked with ``choice``; the capital default is never marked.
        Any other question, and the plain look, is returned unchanged."""
        if not self.styled:
            return question
        return re.sub(r"\[(y/N|Y/n)\](\W*)$", lambda found: "[" + "/".join(self.choice(c) if c.islower() else c for c in found.group(1).split("/")) + "]" + found.group(2), question)

    def command_rows(self, commands: Sequence[str]) -> list[str]:
        """Commands as an indented code block: one per line, never wrapped, no styling inside the command (so a copy runs as printed).  Inside the
        frame a command that fits is framed; one that is wider than the frame is printed whole on its own line, outside it."""
        rows: list[str] = []
        for command in commands:
            line = "    " + _CONTROL.sub("", command).replace("\n", " ")
            rows.append(line)
        return rows

    def heading(self, text: str) -> str:
        return self.paint("text", text, bold=True) if self.styled else text

    def hint(self, text: str) -> str:
        return self.paint("dim", f"// {text}") if self.styled else text

    def key(self, key: str, text: str, plain: str) -> str:
        """A choice: ``<R> retry`` styled, ``1) retry`` plain."""
        return f"{self.choice(f'<{key}>')} {text}" if self.styled else f"  {plain}) {text}"

    def progress(self, done: int, total: int = len(PHASES)) -> str:
        """The progress bar row: one flame per completed step (two columns each), a uniform checker for the rest, exactly ``width`` columns."""
        done = max(0, min(done, total, self.width // 2))
        rest = self.width - 2 * done
        return self.paint("primary", self.flame * done) + self.paint("ember", ("▀▄" * (rest // 2 + 1))[:rest])

    def header_rows(self, done: int = 0, total: int = len(PHASES)) -> list[str]:
        """The header (styled): the title row and the progress bar row."""
        return [self.paint("primary", "FORGECOMMAND // SETUP", bold=True) + self.paint("dim", f"  {done} of {total} steps done"),
                self.progress(done, total)]

    def welcome(self, done: int = 0, total: int = len(PHASES)) -> str:
        """The header (styled), or the plain title."""
        return "\n".join(self.header_rows(done, total)) if self.styled else "ForgeCommand setup"

    def panel_top(self, label: str) -> str:
        fill = max(0, self.width - 7 - len(label))              # "╔═" + "[ label ]" + fill + "╗"
        return self.paint("ember", "╔═") + self.paint("primary", f"[ {label} ]", bold=True) + self.paint("ember", "═" * fill + "╗")

    def panel_bottom(self) -> str:
        return self.paint("ember", "╚" + "═" * (self.width - 2) + "╝")

    def _row(self, row: str) -> str:
        pad = " " * max(0, self.inner - len(_SGR.sub("", row)))
        return f"{self.paint('ember', '║')} {row}{pad} {self.paint('ember', '║')}"

    def panel_line(self, text: str) -> str:
        """One line inside the panel, wrapped to the inner width (breaks fall between words, never inside a coloured run).  A line that names
        a command and is too wide is broken at spaces only, each row but the last ending in `` \\`` so a copy still runs; if one word is wider than
        the frame the line is printed whole, on its own lines outside the frame."""
        plain = _SGR.sub("", text)
        indent = " " * min(len(text) - len(text.lstrip(" ")), 8)       # an indented list keeps its indent on every wrapped row
        if len(plain) > self.inner and "`" not in plain and not plain.lstrip().startswith("[") and (hit := _COMMAND_LINE.search(plain)):
            words = _words(text)
            before = len(plain[:hit.start("cmd")].split())                # the words ahead of the command are prose; the command runs to the end
            room = self.inner - len(indent) - 4                          # " \\" at the end and two spaces of continuation indent
            if any(len(_SGR.sub("", word)) > (room if number >= before else room + 4) for number, word in enumerate(words)):
                return text
            prose = _wrap_words(words[:before], self.inner - len(indent))
            parts = _wrap_words(words[before:], room)
            return "\n".join([self._row(indent + part) for part in prose]
                             + [self._row(indent + ("  " if number else "") + part + (" \\" if number < len(parts) - 1 else ""))
                                for number, part in enumerate(parts)])
        return "\n".join(self._row(indent + part) for part in _wrap_styled(text, self.inner - len(indent)) or [""])

    def prompt_rows(self, prompt: str) -> tuple[str, str, int]:
        """A prompt drawn inside the frame: the complete rows above, then the open last row (left border and prompt, no right border, so typing
        cannot overwrite it); the last part's text; and the spaces left after it for the person to type after."""
        parts = _wrap_styled(prompt.rstrip(" "), self.inner) or [""]
        trailing = max(1, len(prompt) - len(prompt.rstrip(" ")))
        words = _words(parts[-1])
        if len(words) > 1 and _SGR.sub("", words[-1]).startswith("[") and len(_SGR.sub("", parts[-1])) + trailing > self.inner - ANSWER_ROOM:      # RC-ORIGIN-SLASH: no room left to type the answer, so the last word
            parts[-1:] = [" ".join(words[:-1]), words[-1]]                                              # (the default in brackets) moves down and stays with the answer field
        above = [self._row(part) for part in parts[:-1]]
        last = f"{self.paint('ember', '║')} {parts[-1]}{' ' * min(trailing, max(0, self.inner - len(_SGR.sub('', parts[-1]))))}"
        return "\n".join([*above, last]), parts[-1], trailing

    def answered_rows(self, last: str, trailing: int, answer: str) -> str:
        """The prompt's last row again with what was typed after it, wrapped inside the frame; every row complete."""
        lead = len(_SGR.sub("", last)) + trailing
        text = answer.replace("\t", " ")
        if lead > self.inner:
            rows, room = [last], self.inner
        else:
            room = self.inner - lead
            rows, text = [last + " " * trailing + text[:room]], text[room:]
        rows += [text[start:start + self.inner] for start in range(0, len(text), self.inner)]
        return "\n".join(self._row(row) for row in rows)

    def echo_rows(self, last: str, trailing: int, answer: str) -> int:
        """How many terminal rows the prompt's last row plus the typed line took (at least 1), on the terminal's real width."""
        columns = self.columns or self.width
        return max(1, -(-(2 + len(_SGR.sub("", last)) + trailing + len(answer)) // columns))


def _words(text: str) -> list[str]:
    """Split text that may hold complete coloured runs into words; spaces inside a run are not break points."""
    words: list[str] = []
    word, inside = "", False
    for part in re.split(r"(\x1b\[[0-9;]*m)", text):
        if _SGR.fullmatch(part):
            word += part
            inside = part != "\x1b[0m"
            continue
        for char in part:
            if char == " " and not inside:
                if word:
                    words.append(word)
                word = ""
            else:
                word += char
    if word:
        words.append(word)
    return words


ANSWER_ROOM = 24        # columns a prompt's last row keeps free for the typed answer (a dashboard address such as https://host.example.lan is 24)


def _wrap_words(words: list[str], width: int) -> list[str]:
    """Pack whole words into rows of at most ``width`` columns (a word wider than that gets its own row)."""
    rows: list[str] = []
    row = ""
    for item in words:
        if row and len(_SGR.sub("", row)) + 1 + len(_SGR.sub("", item)) > width:
            rows.append(row)
            row = item
        else:
            row = f"{row} {item}" if row else item
    if row:
        rows.append(row)
    return rows


def _wrap_styled(text: str, width: int) -> list[str]:
    """Wrap text that may hold complete coloured runs between words; a word wider than ``width`` (a long path) is cut, plain pieces only."""
    pieces: list[str] = []
    for item in _words(text):
        while len(_SGR.sub("", item)) > width:
            plain = _SGR.sub("", item)
            pieces.append(plain[:width])
            item = plain[width:]
        pieces.append(item)
    return _wrap_words(pieces, width)


def resolve_look(plain: bool, env: Mapping[str, str], stdout: TextIO) -> Look:
    """Plain when asked (``--plain``), ``NO_COLOR`` is set and not empty, ``TERM`` is ``dumb`` or unset, or stdout is not a terminal.
    Styled uses 24-bit colour only when ``COLORTERM`` says ``truecolor`` or ``24bit``; otherwise the 16-colour mapping."""
    if plain or env.get("NO_COLOR") or env.get("TERM", "dumb") in ("dumb", ""):
        return Look(styled=False)
    isatty = getattr(stdout, "isatty", None)
    if not (isatty is not None and isatty()):
        return Look(styled=False)
    columns, rows = _terminal_size(env, stdout)
    width = max(MIN_WIDTH, min(MAX_WIDTH, columns)) if columns else DEFAULT_WIDTH
    return Look(styled=True, truecolor=env.get("COLORTERM", "").lower() in ("truecolor", "24bit"), width=width, rows=rows,
                flame=FLAME_EMOJI if env.get(EMOJI_VARIABLE) == "1" else FLAME, columns=columns,
                colors256="256color" in env.get("TERM", "").lower() or env.get("COLORTERM", "").lower() in ("truecolor", "24bit"))


def _terminal_size(env: Mapping[str, str], stdout: TextIO) -> tuple[int, int]:
    """(columns, rows) of the terminal on ``stdout``; 0 for a value that is not known.  ``COLUMNS`` and ``LINES`` are honoured first."""
    columns = rows = 0
    try:
        size = os.get_terminal_size(stdout.fileno())
        columns, rows = size.columns, size.lines
    except (OSError, ValueError, AttributeError):
        pass
    for name in ("COLUMNS", "LINES"):
        value = env.get(name, "")
        if value.isdigit() and 0 < int(value) < 10000:
            if name == "COLUMNS":
                columns = int(value)
            else:
                rows = int(value)
    return columns, rows


# ----------------------------------------------------------------------------- line editing


def _load_line_editor(out: TextIO) -> bool:
    """R21-WIZARD-INPUT: load Python's line editor, only when an answer can be edited: the wizard writes to the process's own standard output, that and
    standard input are a terminal that can move its cursor, and the locale is UTF-8 (in another one the editor miscounts the box and rewrites bytes
    above ASCII).  Everywhere else the answer is read as before.  No history file is read or written: answers are recalled only within this run, and a
    secret is typed at ``getpass``, which keeps no history."""
    if out is not sys.stdout or os.environ.get("TERM", "") in ("", "dumb"):
        return False
    try:
        if sys.stdin.fileno() != 0 or sys.stdout.fileno() != 1 or not (os.isatty(0) and os.isatty(1)):
            return False
        if locale.nl_langinfo(locale.CODESET).upper() != "UTF-8":
            return False
        import readline
    except (ImportError, OSError, ValueError, AttributeError):
        return False
    readline.parse_and_bind("set enable-bracketed-paste off")       # a pasted line answers as it does without the editor, with no escape bytes around it
    return True


def _editor_prompt(row: str) -> str:
    """The prompt's last row for the line editor: each colour sequence is marked as taking no column (``\\001`` ... ``\\002``), so the editor counts only what shows."""
    return _SGR.sub(lambda found: f"\x01{found.group(0)}\x02", row.replace("\t", " "))


# ----------------------------------------------------------------------------- untrusted files


def _read_untrusted(path: Path, label: str, max_bytes: int, *, require_owner: bool) -> Any:
    """Read one JSON object from a file we do not trust: a regular file, not a link, not writable by others, small, strict JSON."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise WizardError(f"The {label} {path} does not exist.") from None
    except OSError:
        raise WizardError(f"The {label} {path} could not be opened. It must be a regular file, not a link, that you can read.") from None
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise WizardError(f"The {label} {path} is not a regular file, so it was not read.")
        if info.st_mode & 0o022:
            raise WizardError(f"The {label} {path} can be changed by other users, so it was not read, because anyone who can edit it controls what "
                              f"setup does. Run `chmod go-w {shlex.quote(str(path))}` and try again.")
        if require_owner and info.st_uid != os.geteuid():
            raise WizardError(f"The {label} {path} belongs to another user, so it was not read.")
        if info.st_size > max_bytes:
            raise WizardError(f"The {label} {path} is larger than {max_bytes} bytes, so it was not read.")
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise WizardError(f"The {label} {path} is larger than {max_bytes} bytes, so it was not read.")

    def refuse_constant(_name: str) -> Any:
        raise ValueError("not a JSON number")

    def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    try:
        value = json.loads(data.decode("utf-8"), parse_constant=refuse_constant, object_pairs_hook=no_duplicates)
    except (ValueError, RecursionError):
        raise WizardError(f"The {label} {path} is not valid JSON, so it was not read.") from None
    if not isinstance(value, dict):
        raise WizardError(f"The {label} {path} must hold one JSON object, so it was not read.")
    return value


def _exact_keys(value: Mapping[str, Any], required: set[str], optional: set[str], label: str) -> None:
    extra = set(value) - required - optional
    missing = required - set(value)
    if extra or missing:
        raise WizardError(f"The {label} does not have the expected fields ({', '.join(sorted(required | optional))}); "
                          f"{'missing ' + ', '.join(sorted(missing)) if missing else 'unexpected ' + ', '.join(sorted(map(str, extra)))}.")


def _short_text(value: object, label: str) -> str:
    if not isinstance(value, str) or len(value) > _MAX_TEXT or _CONTROL.search(value):
        raise WizardError(f"{label} must be plain text of at most {_MAX_TEXT} characters.")
    return value


def _secret_like(key: str) -> bool:
    if key.endswith("_name"):
        return False        # `stored_key_name` names a stored key; it is not the key
    parts = key.split("_")
    return any(word in key for word in _SECRET_WORDS) or "key" in parts


@dataclass(frozen=True)
class Answers:
    """A validated answers file.  Confirmations are explicit booleans; inputs are non-secret text, numbers or booleans."""

    confirmations: Mapping[str, bool]
    inputs: Mapping[str, Mapping[str, str | int | bool]]
    existing_install: str | None = None     # FC-47g2: "repair", "upgrade" or "exit" when an earlier install is found; never "remove"

    @property
    def skip_agent_program(self) -> bool:
        """P3a: the file says ``"agent-program": {"skip_agent_program": true}`` (load_answers has checked it is exactly true and not given with an agent program)."""
        return self.inputs.get(SKIP_STEP, {}).get(SKIP_KEY) is True

    def confirmed(self, step: str) -> bool:
        return self.confirmations.get(step) is True


def load_answers(path: Path) -> Answers:
    raw = _read_untrusted(path, "answers file", ANSWERS_MAX_BYTES, require_owner=False)
    _exact_keys(raw, {"schema_version"}, {"confirmations", "inputs", "existing_install"}, "answers file")
    if raw["schema_version"] != SCHEMA_VERSION:
        raise WizardError(f'The answers file must have "schema_version": "{SCHEMA_VERSION}".')
    existing = raw.get("existing_install")
    if existing is not None and existing not in ("repair", "upgrade", "exit"):
        raise WizardError('"existing_install" in the answers file must be "repair", "upgrade" or "exit". Removing an earlier install is never taken from a file; '
                          "it is chosen at a terminal, after the plan is shown.")
    confirmations = raw.get("confirmations", {})
    inputs = raw.get("inputs", {})
    if not isinstance(confirmations, dict) or not isinstance(inputs, dict) or len(confirmations) > _MAX_STEPS or len(inputs) > _MAX_STEPS:
        raise WizardError('"confirmations" and "inputs" in the answers file must be objects keyed by step name.')
    for name, value in confirmations.items():
        if not _NAME.fullmatch(str(name)) or type(value) is not bool:
            raise WizardError(f'Each confirmation in the answers file must be a step name set to exactly true or false ("{clean(name)[:60]}" is not).')
    checked: dict[str, dict[str, str | int | bool]] = {}
    for name, step_inputs in inputs.items():
        if not _NAME.fullmatch(str(name)) or not isinstance(step_inputs, dict) or len(step_inputs) > _MAX_INPUTS:
            raise WizardError('Each entry in "inputs" must be a step name with an object of answers.')
        checked[name] = {}
        for key, value in step_inputs.items():
            if not (_INPUT_KEY.fullmatch(str(key)) or _SERVER_CONFIRM_KEY.fullmatch(str(key))):
                raise WizardError(f"An answer name in the answers file ({clean(key)[:60]!r}) must be lower-case letters, digits and underscores.")
            if _secret_like(key):
                raise WizardError(f"The answers file has an answer called {key!r}. It can name a stored key (for example `stored_key_name`) but "
                                  "never hold a key or other secret; type secrets at the hidden prompt instead.")
            if type(value) is str:
                checked[name][key] = _short_text(value, f"The answer {key!r}")
            elif key in NAMED_CONFIRM_KEYS and type(value) is list and len(value) <= _MAX_NAMED_CONFIRM:
                # FC-HEADLESS-CONFIRM: only these two keys may hold a list (of connection ids); the step refuses anything that is not exactly the id(s) it is about to act on.
                if not value or not all(type(item) is str for item in value):
                    raise WizardError(f'The answer {key!r} in the answers file must be one connection id, or a list of connection ids as text. Nothing was changed.')
                checked[name][key] = tuple(_short_text(item, f"Each id in {key!r}") for item in value)     # type: ignore[assignment]
            elif type(value) in (int, bool) and (type(value) is bool or abs(value) < 2**53):
                checked[name][key] = value
            else:
                raise WizardError(f"The answer {key!r} in the answers file must be text, a whole number or true/false.")
    given = checked.get(SKIP_STEP, {})
    if SKIP_KEY in given:
        if given[SKIP_KEY] is not True:
            raise WizardError(f'"{SKIP_KEY}" in the answers file must be exactly true (not false, "yes" or a number). Leave it out to set up with the agent tool.')
        if "agent_program" in given:
            raise WizardError(f'The answers file gives both "{SKIP_KEY}" and "agent_program" for the {SKIP_STEP} step. They contradict each other: '
                              "remove one. Skip the agent tool, or name the program to use.")
    return Answers(confirmations=dict(confirmations), inputs=checked, existing_install=existing)


@dataclass
class ResumeRecord:
    """The cursor: the step reached and a digest of each step's non-secret inputs.  It is never evidence that a step is done."""

    reached_step: str = ""
    digests: dict[str, str] = field(default_factory=dict)
    declined_agent_tool: str = ""   # FC-48s4: the source_sha256 of a candidate agent tool the person declined to qualify ("" when none), so it is not asked again
    pending_host_action: str = ""   # FC-41.4: the one named host action (HOST_ACTIONS) the run stopped for in the Kubernetes install ("" when none); never a command
    # QF-1: the time from the start of setup to the first activation.  An install spans resumes and separate processes, so a monotonic clock (which restarts
    # with the process) cannot measure it; these are wall-clock UTC values taken from the session's clock seam, set once and kept on resume.
    install_started_at: str = ""    # UTC ISO time the record was first created ("" in a record written before this field)
    install_seconds: int | None = None   # whole seconds from install_started_at to the first activation (None until then, and never stored when it is unknown)
    first_activation_at: str = ""   # UTC ISO time of the first activation ("" until then)
    completed_at: str = ""          # UTC ISO time setup first ended Complete ("" until then); with first_activation_at it tells a finished install from a stopped first run
    last_run_complete: bool = False  # R19: the run that wrote this record ended Complete (a later run clears it when it first saves the record)
    # R20-RECENT-RUN-CONFIRM: written and cleared together with last_run_complete, so both are about that one run (completed_at keeps the first time only)
    last_finished_at: str = ""      # UTC ISO time that run ended Complete ("" in a record written before this field)
    last_qualified_fleet: str = ""  # the Fleet that run qualified ("" when it qualified none)
    # R16: the non-secret answers the person gave in each step (names, paths, yes/no choices), so a resume does not ask them again.  Never a consent (a yes to a
    # write or a service change), never a secret, never a fact: a resume still checks every step's state live.
    answers: dict[str, dict[str, str | int | bool]] = field(default_factory=dict)

    @property
    def finished(self) -> bool:
        """The setup this record belongs to finished: the Fleet was activated, or a run ended Complete.  The record stays after that, so a re-run is an earlier install."""
        return bool(self.first_activation_at or self.completed_at)

    def recent_finish(self, now: datetime) -> datetime | None:
        """When the run that wrote this record ended Complete, if that was within ``RECENT_FINISH`` before ``now``; else None (also for a time after ``now``)."""
        at = _utc_time(self.last_finished_at)
        if not self.last_run_complete or at is None or not timedelta(0) <= now - at <= RECENT_FINISH:
            return None
        return at

    def to_object(self) -> dict[str, Any]:
        found: dict[str, Any] = {"schema_version": SCHEMA_VERSION, "reached_step": self.reached_step,
                                 "steps": {name: {"input_digest": digest, **({"answers": dict(self.answers[name])} if self.answers.get(name) else {})}
                                           for name, digest in sorted(self.digests.items())}}
        if self.declined_agent_tool:
            found["declined_agent_tool"] = self.declined_agent_tool
        if self.pending_host_action:
            found["pending_host_action"] = self.pending_host_action
        if self.install_started_at:
            found["install_started_at"] = self.install_started_at
        if self.install_seconds is not None:
            found["install_seconds"] = self.install_seconds
        if self.first_activation_at:
            found["first_activation_at"] = self.first_activation_at
        if self.completed_at:
            found["completed_at"] = self.completed_at
        if self.last_run_complete:
            found["last_run_complete"] = True
        if self.last_finished_at:
            found["last_finished_at"] = self.last_finished_at
        if self.last_qualified_fleet:
            found["last_qualified_fleet"] = self.last_qualified_fleet
        return found


def _utc_time(value: object) -> datetime | None:
    """A UTC-aware time from an ISO text, or None when it is not one."""
    if not isinstance(value, str) or not value or len(value) > 64:
        return None
    try:
        found = datetime.fromisoformat(value)
    except ValueError:
        return None
    return found if found.tzinfo is not None else None


def _is_record_name(value: object) -> bool:
    """A name the record may hold and a line on the screen may show: text of bounded length with only printable characters ("" for none)."""
    return isinstance(value, str) and len(value) <= _MAX_TEXT and value.isprintable()


def _span_words(seconds: int) -> str:
    """A time span in the two largest units a person reads at a glance: 42 s, 12 min 34 s, 2 h 5 min, 3 days 4 h."""
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, seconds = divmod(rest, 60)
    if days:
        return f"{days} day{'s' if days != 1 else ''} {hours} h"
    if hours:
        return f"{hours} h {minutes} min"
    return f"{minutes} min {seconds} s" if minutes else f"{seconds} s"


def read_record(state_root: Path) -> ResumeRecord:
    path = state_root / RECORD_NAME
    raw = _read_untrusted(path, "resume record", RECORD_MAX_BYTES, require_owner=True)
    _exact_keys(raw, {"schema_version", "reached_step", "steps"}, {"declined_agent_tool", "pending_host_action", "install_started_at", "install_seconds", "first_activation_at", "completed_at",
                                                                      "last_run_complete", "last_finished_at", "last_qualified_fleet"}, "resume record")
    steps = raw["steps"]
    reached = raw["reached_step"]
    if (raw["schema_version"] != SCHEMA_VERSION or not isinstance(reached, str) or not (reached == "" or _NAME.fullmatch(reached))
            or not isinstance(steps, dict) or len(steps) > _MAX_STEPS):
        raise WizardError(f"The resume record {path} is not in the expected form, so it was not used. "
                          "Run `forgecommand setup wizard` (without --resume) to start again; every step is re-checked anyway.")
    declined = raw.get("declined_agent_tool", "")
    if not isinstance(declined, str) or not (declined == "" or _DIGEST.fullmatch(declined)):
        raise WizardError(f"The resume record {path} is not in the expected form, so it was not used. "
                          "Run `forgecommand setup wizard` (without --resume) to start again; every step is re-checked anyway.")
    pending = raw.get("pending_host_action", "")
    if not isinstance(pending, str) or not (pending == "" or pending in HOST_ACTIONS):
        raise WizardError(f"The resume record {path} names a host action this wizard does not know, so it was not used. "
                          "Run `forgecommand setup wizard` (without --resume) to start again; every step is re-checked anyway.")
    started, activated, seconds = raw.get("install_started_at", ""), raw.get("first_activation_at", ""), raw.get("install_seconds")
    completed, finished = raw.get("completed_at", ""), raw.get("last_finished_at", "")
    if ((started != "" and _utc_time(started) is None) or (activated != "" and _utc_time(activated) is None) or (completed != "" and _utc_time(completed) is None)
            or (finished != "" and _utc_time(finished) is None)
            or (seconds is not None and (isinstance(seconds, bool) or not isinstance(seconds, int) or seconds < 0))
            or raw.get("last_run_complete", True) is not True):
        raise WizardError(f"The resume record {path} has a time that is not in the expected form, so it was not used. "
                          "Run `forgecommand setup wizard` (without --resume) to start again; every step is re-checked anyway.")
    fleet = raw.get("last_qualified_fleet", "")
    if not _is_record_name(fleet):
        raise WizardError(f"The resume record {path} is not in the expected form, so it was not used. "
                          "Run `forgecommand setup wizard` (without --resume) to start again; every step is re-checked anyway.")
    digests: dict[str, str] = {}
    kept: dict[str, dict[str, str | int | bool]] = {}
    for name, entry in steps.items():
        if (not _NAME.fullmatch(str(name)) or not isinstance(entry, dict) or not {"input_digest"} <= set(entry) <= {"input_digest", "answers"}
                or not isinstance(entry["input_digest"], str) or not _DIGEST.fullmatch(entry["input_digest"])):
            raise WizardError(f"The resume record {path} is not in the expected form, so it was not used. "
                              "Run `forgecommand setup wizard` (without --resume) to start again; every step is re-checked anyway.")
        digests[name] = entry["input_digest"]
        if "answers" in entry:
            given = entry["answers"]
            if (not isinstance(given, dict) or len(given) > _MAX_INPUTS
                    or not all(isinstance(key, str) and _INPUT_KEY.fullmatch(key) and not _secret_like(key) for key in given)
                    or not all(isinstance(item, str) and len(item) <= _MAX_TEXT and not _CONTROL.search(item) or (isinstance(item, (bool, int)) and abs(item) < 2**31)
                               for item in given.values())):
                raise WizardError(f"The resume record {path} is not in the expected form, so it was not used. "
                                  "Run `forgecommand setup wizard` (without --resume) to start again; every step is re-checked anyway.")
            kept[name] = dict(given)
    return ResumeRecord(reached_step=reached, digests=digests, declined_agent_tool=declined, pending_host_action=pending,
                        install_started_at=started, install_seconds=seconds, first_activation_at=activated, completed_at=completed,
                        last_run_complete=raw.get("last_run_complete") is True, last_finished_at=finished, last_qualified_fleet=fleet, answers=kept)


def _replace_atomically(state_root: Path, name: str, payload: bytes) -> None:
    """Write ``state_root/name`` atomically with mode 0600: a temporary file in the same directory, flushed, then renamed over the old one."""
    descriptor, temporary = tempfile.mkstemp(prefix=".wizard-", suffix=".tmp", dir=state_root)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, state_root / name)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def secure_state_root(state_root: Path) -> None:
    """FC-41.3a2 (r1-S8): create the setup-state folder 0700.  A symlink in its place is refused; an existing folder wider than 0700 is set to 0700 when this user owns it,
    and refused (naming the path and the fix) when someone else does."""
    if state_root.is_symlink():
        raise WizardError(f"The setup-state folder {state_root} is a symbolic link, so it was not used. Remove the link or choose another place with --state-root.")
    state_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = state_root.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise WizardError(f"The setup-state place {state_root} is not a folder, so it was not used. Remove it or choose another place with --state-root.")
    if stat.S_IMODE(info.st_mode) & 0o077:
        if info.st_uid != os.getuid():
            raise WizardError(f"The setup-state folder {state_root} is open to other users and is owned by someone else, so it was not used. "
                              "Choose a folder of your own with --state-root, or ask its owner to run `chmod 700` on it.")
        os.chmod(state_root, 0o700)


def write_record(state_root: Path, record: ResumeRecord) -> None:
    """Write the record atomically, then a note beside it (``wizard.json.sha256``) holding the sha256 of exactly those bytes.  ``setup reset`` removes the
    record only while its digest still equals the note's, so a record someone edited afterwards is kept.  The note is a separate file written second: a
    crash between the two leaves a record that does not match its note, which reset keeps (the safe side)."""
    payload = (json.dumps(record.to_object(), sort_keys=True, indent=2) + "\n").encode("utf-8")
    secure_state_root(state_root)
    _replace_atomically(state_root, RECORD_NAME, payload)
    _replace_atomically(state_root, RECORD_NAME + DIGEST_NOTE_SUFFIX, (hashlib.sha256(payload).hexdigest() + "\n").encode("ascii"))


def input_digest(given: Mapping[str, str | int | bool]) -> str:
    """Digest of a step's non-secret inputs.  Only text, whole numbers and booleans can be in ``given``, so a secret cannot get in."""
    return hashlib.sha256(json.dumps(dict(given), sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


# ----------------------------------------------------------------------------- running commands


_TAKE_THE_TERMINAL = ("import fcntl, os, sys, termios\n"
                      "try:\n    fcntl.ioctl(0, termios.TIOCSCTTY, 0)\nexcept OSError:\n    pass\n"
                      "os.execvp(sys.argv[1], sys.argv[1:])\n")


def _terminal_input() -> bool:
    try:
        return os.isatty(0)
    except OSError:
        return False


def _copy_window_size(source: int, target: int) -> None:
    try:
        fcntl.ioctl(target, termios.TIOCSWINSZ, fcntl.ioctl(source, termios.TIOCGWINSZ, b"\0" * 8))
    except OSError:
        pass


def _run_on_pseudo_terminal(argv: list[str], env: dict[str, str], show: Callable[[str, bool | None], None]) -> int:
    """R17-WIZARD-PTY: run a passed-through command on a new pseudo-terminal and return its exit code.

    The command's input, output and errors are that terminal (so it finds a person there, as at the wizard's own terminal, and its hidden prompts
    stay hidden: the terminal echoes only what the command lets it echo).  The command is that terminal's session leader, so Ctrl-C and a window
    size change reach it.  The size is looked at while the command runs, not taken from a signal handler: Python cannot put back the handler the
    line editor installs for it.  The wizard copies each key typed at its own terminal to the command, and draws what the command prints inside the
    step box; the wizard's terminal is set back on every way out.
    """
    master, slave = pty.openpty()
    _copy_window_size(0, slave)
    try:
        child = subprocess.Popen([sys.executable, "-I", "-c", _TAKE_THE_TERMINAL, *argv], env=env, stdin=slave, stdout=slave, stderr=slave,
                                 start_new_session=True)
    except BaseException:
        os.close(master)
        raise
    finally:
        os.close(slave)
    saved = termios.tcgetattr(0)
    try:
        keys = termios.tcgetattr(0)
        keys[3] &= ~(termios.ICANON | termios.ECHO)       # each key goes to the command as typed; the command's terminal edits and echoes the line
        keys[6][termios.VMIN], keys[6][termios.VTIME] = 1, 0
        termios.tcsetattr(0, termios.TCSANOW, keys)
        _bridge(master, show)
        return child.wait()
    except BaseException:
        if child.poll() is None:
            try:
                os.killpg(child.pid, signal.SIGINT)
            except ProcessLookupError:
                pass
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        raise
    finally:
        termios.tcsetattr(0, termios.TCSADRAIN, saved)
        os.close(master)


WINDOW_CHECK_SECONDS = 0.2           # how soon a passed-through command learns of a new window size


def _bridge(master: int, show: Callable[[str, bool | None], None]) -> None:
    """Copy keys to the command and its lines to ``show`` until every holder of the terminal has closed it.  A last row with no newline after a short
    wait is its question (``show(text, True)``); what follows on that row is the echo of the answer (``show(text, None)``), drawn as it comes."""
    decoder = codecs.getincrementaldecoder("utf-8")("replace")
    pending, answering, keyboard = "", False, True
    while True:
        asking = bool(pending) and not answering
        ready, _, _ = select.select([master, 0] if keyboard else [master], [], [], 0.3 if asking else WINDOW_CHECK_SECONDS)
        _copy_window_size(0, master)        # the command is signalled only when the size differs
        if not ready:
            if asking:
                show(pending, True)
                pending, answering = "", True
            continue
        if 0 in ready:
            typed = os.read(0, 1024)
            keyboard = bool(typed)
            try:
                os.write(master, typed)
            except OSError:
                pass
        if master not in ready:
            continue
        try:
            data = os.read(master, 4096)
        except OSError:     # Linux: EIO once the command and everything it started have closed the terminal
            data = b""
        if not data:
            break
        text = decoder.decode(data)
        if answering:
            echoed, newline, text = text.partition("\n")
            show(echoed.replace("\r", "") + newline, None)
            if not newline:
                continue
            answering = False
        *lines, pending = (pending + text).replace("\r\n", "\n").split("\n")
        for line in lines:
            show(line, False)
    rest = pending + decoder.decode(b"", final=True)
    if answering:
        show("\n", None)
    elif rest:
        show(rest, False)


class CommandRunner:
    """Runs ``forgecommand`` (this interpreter, ``-P -m forgecommand.entry``) as an argument list, never through a shell."""

    child_sink: Callable[[str, bool | None], None] | None = None    # set by the engine around a passed-through command in the styled look: draws its lines (text, is_open_row; None: the echo of an answer)

    def __init__(self, env: Mapping[str, str] | None = None) -> None:
        self._env = dict(os.environ if env is None else env)

    @property
    def environment(self) -> dict[str, str]:
        """A copy of the environment every child runs with (a step reads ``FORGECOMMAND_ROOT`` and ``PATH`` from here, never from the process)."""
        return dict(self._env)

    def executable(self) -> list[str]:
        """The program prefix: this wizard's own interpreter running the package it imported (no PATH lookup, no sibling-file lookup)."""
        return [sys.executable, "-P", "-m", "forgecommand.entry"]

    def _argv(self, args: Sequence[str]) -> list[str]:
        for arg in args:
            if not isinstance(arg, str) or "\x00" in arg:
                raise WizardError("The wizard built a command argument that is not plain text, so nothing was run.")
        if any(arg in ("--yes", "-y") for arg in args):
            raise WizardError("The wizard never passes --yes: a command's own confirmation is answered by you, and a plan is confirmed "
                              "with its digest. Nothing was run.")
        return [*self.executable(), *args]

    def child_env(self, args: Sequence[str], extra: Mapping[str, str] | None = None) -> dict[str, str]:
        """The environment for one child: ``self._env`` plus ``extra``, and the wizard marker for ``qualification run`` (it then prints one line in place of the activation commands, because the next step activates)."""
        env = {**self._env, **(extra or {})}
        if list(args[:2]) == ["qualification", "run"]:
            env["FORGECOMMAND_SETUP_WIZARD"] = "1"
        return env

    def passthrough(self, args: Sequence[str]) -> CommandOutcome:
        """Interactive: the person's terminal is the command's terminal, so the command asks its own question.

        When the wizard draws the command's lines in the step box (``child_sink`` set) and its own input is a terminal, the command runs on a
        pseudo-terminal the wizard reads and types into, so its input, output and errors are all terminals (a command that refuses without a
        person at a terminal still runs).  No timeout: the command is waiting on a person, who may take as long as they need.
        """
        argv = self._argv(args)
        show = self.child_sink
        if show is None:
            completed = subprocess.run(argv, env=self.child_env(args), check=False)
            return CommandOutcome(completed.returncode, "", "", None)
        if _terminal_input():
            return CommandOutcome(_run_on_pseudo_terminal(argv, self.child_env(args, {"PYTHONUNBUFFERED": "1"}), show), "", "", None)
        # No terminal on the wizard's input (a test, a pipe): the wizard draws the command's lines itself (inside the step box).  Its output and
        # errors come back on one pipe, and a last row with no newline yet (its question) is shown after a short wait so the person can see it.
        with subprocess.Popen(argv, env=self.child_env(args, {"PYTHONUNBUFFERED": "1"}), stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
            assert child.stdout is not None
            decoder = codecs.getincrementaldecoder("utf-8")("replace")
            pending = ""
            while True:
                ready, _, _ = select.select([child.stdout], [], [], 0.3 if pending else None)
                if not ready:
                    show(pending, True)
                    pending = ""
                    continue
                data = os.read(child.stdout.fileno(), 4096)
                if not data:
                    break
                *lines, pending = (pending + decoder.decode(data)).split("\n")
                for line in lines:
                    show(line, False)
            if pending + decoder.decode(b"", final=True):
                show(pending, False)
            return CommandOutcome(child.wait(), "", "", None)

    def spawn(self, args: Sequence[str]) -> subprocess.Popen[bytes]:
        """QF-4b: start a command that never asks anything, in its own process group (Ctrl-C at the wizard's terminal does not reach it; the wizard stops it itself),
        with no standard input and its output and errors on one pipe for the caller to read."""
        return subprocess.Popen(self._argv(args), env=self.child_env(args), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)

    def capture_confirmed(self, args: Sequence[str]) -> CommandOutcome:
        """FC-HEADLESS-CONFIRM: run a command with its own ``--yes`` and the fixed reason ``ANSWERS_FILE_REASON``, output captured, no terminal.

        Only ``StepContext.run_answers_confirmed`` calls this, after the answers file named the exact connection id.  ``args`` itself may still not hold ``--yes``.
        """
        return self.capture(args, as_json=False, _confirmed=True)

    def capture(self, args: Sequence[str], *, secret: Secret | None = None, answer_yes: bool = False, as_json: bool = True, _confirmed: bool = False) -> CommandOutcome:
        """Run with output captured (and ``--json`` unless ``as_json`` is false).

        A ``secret`` goes to the child's standard input and nowhere else.  If the child echoes it, the child's output is dropped.
        ``answer_yes`` writes one ``y`` line to the child's own confirmation prompt (answers mode, after an explicit true).
        """
        command = list(args)
        if as_json and "--json" not in command:
            command.append("--json")
        argv = self._argv(command)
        if _confirmed:
            argv += ["--yes", "--reason", ANSWERS_FILE_REASON]
        feed: str | None = None
        if secret is not None:
            feed = secret.reveal_to_child() + "\n"
        elif answer_yes:
            feed = "y\n"
        try:
            completed = subprocess.run(argv, env=self._env, input=None if feed is None else feed.encode("utf-8"),
                                       stdin=None if feed is not None else subprocess.DEVNULL, capture_output=True, check=False,
                                       timeout=COMMAND_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            raise WizardError("The command did not finish in time, so the wizard stopped waiting for it.") from None
        out = completed.stdout[:CHILD_OUTPUT_LIMIT].decode("utf-8", "replace")
        err = completed.stderr[:CHILD_OUTPUT_LIMIT].decode("utf-8", "replace")
        if secret is not None:
            needle = secret.reveal_to_child().strip("\n")
            if needle and (needle in out or needle in err):
                return CommandOutcome(completed.returncode, "", "", None, withheld=True)
        data: Any = None
        if as_json:
            try:
                data = json.loads(out)
            except ValueError:
                data = None
        return CommandOutcome(completed.returncode, out, err, data)


# ----------------------------------------------------------------------------- the engine


def read_switches(capture: Callable[[Sequence[str]], CommandOutcome]) -> tuple[bool, bool, bool] | None:
    """``(paused, workers drained, emergency stop)`` as ``forgecommand status`` reports them now; ``None`` when they could not be read."""
    try:
        outcome = capture(["status"])
    except (OSError, WizardError):      # batch 22 gate: a launcher that cannot be run here is "could not be read", never a crash after Complete
        return None
    data = outcome.data
    if outcome.code != 0 or not isinstance(data, dict) or not all(isinstance(data.get(key), bool) for key in ("paused", "workers_drain", "emergency_stop")):
        return None
    return data["paused"], data["workers_drain"], data["emergency_stop"]


def installed_launcher(env: Mapping[str, str]) -> str | None:
    """The installed launcher (``$HOME/.local/bin/forgecommand``) as a person should type it in a new shell: the short name when its folder is on PATH, else its full path;
    None when there is no executable launcher there."""
    home = env.get("HOME")
    launcher = Path(home, ".local", "bin", LAUNCHER_NAME) if home and os.path.isabs(home) else None
    if launcher is None or not launcher.is_file() or not os.access(launcher, os.X_OK):
        return None
    folders = [os.path.realpath(entry) for entry in env.get("PATH", "").split(os.pathsep) if entry]
    return LAUNCHER_NAME if os.path.realpath(launcher.parent) in folders else str(launcher)


@dataclass
class Session:
    """Everything one run needs.  Tests pass fake streams and a fake runner; the command line passes the real ones."""

    steps: Sequence[Step]
    look: Look
    out: TextIO
    err: TextIO
    state_root: Path
    runner: CommandRunner
    answers: Answers | None = None
    interactive: bool = True
    resume: ResumeRecord | None = None
    custom_state_root: bool = False
    completion: Callable[[], FactResult] | None = None
    read_line: Callable[[str], str] | None = None
    read_secret: Callable[[str], str] | None = None
    model_service: Any = None       # USE-06: ``setup_endpoint.ModelServiceSeam`` (find the service of a server on this machine, write and start its user unit); None skips that early check
    declined_agent_tool: str = ""                             # source_sha256 of a candidate agent tool declined (loaded from the record, written back by _persist)
    existing_choice: str | None = None                          # "repair" or "upgrade" once the earlier-install menu was answered (menu or answers file); None on a fresh install
    pending_host_action: str = ""                               # FC-41.4: the named host action this run stopped for; set by a step, written by _persist, never loaded from an earlier run
    names: dict[str, str] = field(default_factory=dict)         # the connection, Fleet and deployment names chosen this run (default: the model server's name)
    shared: dict[str, bool | str] = field(default_factory=dict)       # yes/no choices and one-word choices that several steps of one run read (asked once)
    offered: dict[str, str] = field(default_factory=dict)       # non-secret text an earlier step offers to a later one (not recorded, never a default for an answers file)
    back_enabled: bool = False  # true while a step asks its questions at a terminal (check, change, action): "back" then starts the step again
    framed: bool = False        # styled look only: lines are drawn inside the open step panel
    logged_said: bool = False   # a command of this step already said where its full result is logged
    header_done: int = -1       # styled look only: the step count the header last showed (-1: not shown yet)
    alt_screen: bool = False    # styled look only: the wizard is drawing in the terminal's alternate screen (left once, on every exit)
    position: str = "Stopped before the first step."   # where the run stands, for the summary printed on the normal screen after the alternate screen is left
    done_this_run: list[str] = field(default_factory=list)   # titles of the steps that reached Done this run
    skipped_titles: list[str] = field(default_factory=list)  # titles among those that were done only because the person chose nothing (an optional step): the summary adds "(skipped)"
    skipped_steps: list[str] = field(default_factory=list)   # P3a: titles of the steps skipped because the answers file said skip_agent_program
    skipped_detail: str = ""    # P3b: what the host half says was skipped, when the skip happened in the pod (the pod's own output lists the steps)
    except_next: str = ""       # P3b: the host half's own next-step sentence for the "Set up except the agent tool" state (empty: the wizard's own)
    summary_command: str = ""   # the command the summary shows (empty: the resume command)
    stop_headline: str = ""     # the first line of the summary (Ctrl-C, start over, complete); the lead-in to the command is ``lead_in``
    lead_in: str = "To continue, run:"
    stop_reason: str = ""       # one clean line: why the run ended, when the person has not already read and answered it
    next_commands: tuple[str, ...] = ()   # P4-07: the commands that start work after Complete (the Kubernetes host half sets them; empty: the session works them out)
    next_dashboard: str = ""    # P4-07: the sentence that says where the dashboard is (the Kubernetes host half sets it; empty: the session reads the listener record)
    summary_after: str = ""     # P4-07: one sentence printed after the summary's command block
    clock: Callable[[], datetime] = lambda: datetime.now(UTC)   # QF-1: the wall-clock seam for the install timer (tests pass a fake)
    record: ResumeRecord | None = None   # the record this run writes (set by the engine), so a step's first-activation note is saved at once
    qualified_fleet: str = ""    # the Fleet this run qualified (set by the qualification step; written to the record only when the run ends Complete)
    replaying: bool = False     # R16: a step before the stopped one is being checked again from its kept answers; a question there is not asked (the step is asked normally instead)
    muted: bool = False         # R16: while a quiet check runs, what the step would say is dropped
    quiet_numbers: list[int] = field(default_factory=list)   # R16: the step numbers that passed quietly since the last line said so
    changed_since: dict[str, str] = field(default_factory=dict)   # R17: step name -> why a step done at the stop is asked again; said once, in that step's Not done line
    done_numbers: dict[str, int] = field(default_factory=dict)    # R17: title -> step number, for the stop summary

    def note_first_activation(self) -> None:
        """QF-1: once, when the Fleet is first activated, say and store the time since the setup started.  An unreadable or negative span says "unknown" and stores nothing."""
        record = self.record
        if record is not None and (record.first_activation_at or record.finished):
            return          # an earlier run already activated or finished setup; the first activation's time stays (R19: never said again)
        if self.existing_choice is not None:
            return          # R19: a Repair or an Upgrade of an earlier install is not the first setup, so its activation is not the first one
        now = self.clock()
        started = _utc_time(record.install_started_at) if record is not None else None
        seconds = int((now - started).total_seconds()) if started is not None and now.tzinfo is not None else -1
        if record is None or seconds < 0:
            self.say("Time from the start of setup to the first activation: unknown.")
            return
        record.install_seconds, record.first_activation_at = seconds, now.astimezone(UTC).isoformat()
        self.say(f"Time from the start of setup to the first activation: {_span_words(seconds)}.")
        try:
            _persist(self, record)
        except WizardError:
            pass            # the activation is done; the next write of the record carries these fields

    def show_header(self, done: int, total: int) -> None:
        """Draw the header for ``done`` of ``total`` completed steps: pinned at the top (redrawn in place) or, without a scroll region, in the flow when it changed."""
        look = self.look
        if not look.styled or done == self.header_done:
            return
        first = self.header_done < 0
        self.header_done = done
        if first and not self.alt_screen:
            self.out.write("\x1b[?1049h")
            self.alt_screen = True
        title, bar = look.header_rows(done, total)
        if look.pinned:
            if first:
                self.out.write(f"{chr(10) * look.rows}\x1b[1;1H{title}\x1b[K\r\n{bar}\x1b[K\x1b[3;{look.rows}r\x1b[3;1H")
            else:
                self.out.write(f"\x1b7\x1b[1;1H{title}\x1b[K\x1b[2;1H{bar}\x1b[K\x1b8")
            self.out.flush()
        else:
            self.say(f"{title}\n{bar}")

    def reset_screen(self) -> None:
        """Release the scroll region (every exit path); a no-op unless the header was pinned."""
        if self.look.pinned and self.header_done >= 0:
            self.out.write("\x1b[r")
            self.out.flush()

    def leave_screen(self, clear: bool = False) -> None:
        """Leave the alternate screen exactly once (cursor shown, styles reset, scroll region released); a no-op when it was never entered.

        ``clear`` (a finished run) then clears the visible normal screen only (cursor home, erase display), so the installer lines printed before the wizard
        do not sit above "Setup is complete."; the scrollback is never erased (no ``ESC [ 3 J``), so those lines can still be scrolled back to."""
        if not self.alt_screen:
            return
        self.alt_screen = False
        self.framed = False
        self.reset_screen()
        self.out.write("\x1b[?25h\x1b[0m\x1b[?1049l" + ("\x1b[H\x1b[2J" if clear else ""))
        self.out.flush()

    def print_summary(self) -> None:
        """On the normal screen after the alternate screen: where the run stopped, what was done, and the command to continue."""
        if self.stop_headline:
            print(self.stop_headline, file=self.out, flush=True)
        if self.stop_reason:
            print(f"Stopped: {self.stop_reason}", file=self.out, flush=True)
        if self.position != self.stop_headline:        # a finished run's headline and position are the same sentence: said once
            print(self.position, file=self.out, flush=True)
        if self.done_this_run:
            print("Done this run:", file=self.out, flush=True)
            for title in self.done_this_run:
                number = self.done_numbers.get(title)
                shown = title + (" (skipped)" if title in self.skipped_titles else "")
                rows = _wrap_styled(f"- Step {number}: {shown}" if number else f"- {shown}", max(20, self.look.width - 2))
                print("\n".join("  " + (row if index == 0 else "  " + row) for index, row in enumerate(rows)), file=self.out, flush=True)
        else:
            print("Done this run: nothing.", file=self.out, flush=True)
        print(self.lead_in, file=self.out, flush=True)
        self.command_block(*((self.summary_command or self.resume_command(),) if not self.next_commands else self.next_commands))
        if self.summary_after:
            print(self.summary_after, file=self.out, flush=True)

    def _draw_prompt(self, prompt: str) -> tuple[str, int] | None:
        """In the styled frame, draw the prompt (the last row open, with no right border) and leave the cursor after it; None when not framed."""
        if not (self.look.styled and self.framed):
            return None
        rows, last, trailing = self.look.prompt_rows(prompt)
        self.out.write(rows)
        self.out.flush()
        return last, trailing

    def _redraw_prompt(self, drawn: tuple[str, int], answer: str | None) -> None:
        """After the line is read: go back over the rows the echo used, clear them, and draw complete framed rows (the prompt and the answer;
        the prompt alone when ``answer`` is None, a secret)."""
        last, trailing = drawn
        shown = "" if answer is None else clean(answer).replace("\n", " ")
        up = self.look.echo_rows(last, trailing, shown if answer is not None else "")
        text = self.look.answered_rows(last, trailing if answer is not None else 0, shown)
        self.out.write(f"\r\x1b[{up}A\x1b[J{text}\n")
        self.out.flush()

    def say(self, text: str = "") -> None:
        if self.muted:
            return
        # Plain output never carries an escape byte, whatever a step or a child sent; styled output is built from already-cleaned parts.
        if self.look.styled and self.framed:
            text = self.look.panel_line(text)
        print(text if self.look.styled else _CONTROL.sub("", text), file=self.out, flush=True)

    def say_wide(self, text: str) -> None:
        """A line outside the step box, wrapped to the screen width (the continuation rows are indented two columns).  Inside the box, ``say`` wraps it."""
        if self.muted:
            return
        if self.look.styled and self.framed:
            self.say(text)
            return
        rows = _wrap_styled(text if self.look.styled else _CONTROL.sub("", text), max(20, self.look.width - 2)) or [""]
        print("\n".join(row if number == 0 else "  " + row for number, row in enumerate(rows)), file=self.out, flush=True)

    def show_child(self, line: str, open_row: bool | None) -> None:
        """A line a passed-through command printed, drawn inside the step box.  A last row with no newline (its question) is left open for the answer;
        ``open_row`` None is the echo of that answer as it is typed (printable text, erase and the closing newline only)."""
        line = _ESCAPE_SEQUENCE.sub("", line)         # removed whole: dropping only the escape byte would leave its parameters as text
        if open_row is None:
            self.out.write("".join(ch for ch in line if ch.isprintable() or ch in "\b\n"))
            self.out.flush()
            return
        text = clean(line.rsplit("\r", 1)[-1])
        if text.startswith(_LOGGED_NOTE):
            if self.logged_said:
                return                 # once in a step is enough
            self.logged_said = True
        if not open_row:
            self.say(text)
            return
        text = self.look.mark_yes_no(text)
        rows, _last, _trailing = self.look.prompt_rows(text if text.endswith(" ") else text + " ")
        self.out.write(rows)
        self.out.flush()

    def command_block(self, *commands: str) -> None:
        """Print commands after the sentence that introduces them: an indented code block, one per line, never wrapped."""
        for line in self.look.command_rows(commands):
            if self.look.styled and self.framed and len(line) <= self.look.inner:
                print(self.look._row(line), file=self.out, flush=True)
            else:
                print(line, file=self.out, flush=True)

    def interrupted(self) -> None:
        """Ctrl-C: give the terminal back (cursor shown, styles reset, scroll region released), clear the wizard's screen (a styled terminal only),
        and print exactly two lines: that it stopped with nothing undone, and the command to continue."""
        if self.look.styled and self.alt_screen:
            self.stop_headline = "Stopped: you pressed Ctrl-C. Nothing is undone."
            return                  # run_wizard leaves the alternate screen and prints the summary
        if self.look.styled:
            self.out.write("\x1b[?25h\x1b[0m")
            self.reset_screen()
            self.out.write("\x1b[2J\x1b[H")
            self.framed = False
            self.out.flush()
        print("Stopped: you pressed Ctrl-C. Nothing is undone. To continue, run:", file=self.out, flush=True)
        self.command_block(self.resume_command())

    def _command(self, *, resume: bool) -> str:
        """A command that works in a new login shell, not only in this one.

        The launcher by its short name when its folder is on PATH, else by its full path; with no launcher yet, the installer that started this
        run (its path comes from the environment and is used only when it is an existing absolute file); else the full path of the command found when it is inside a virtual environment.
        """
        env = self.runner.environment
        from .workstation_setup import KUBERNETES_HOST_RESUME_COMMAND, container_mode, host_compose_command, kubernetes_mode
        if kubernetes_mode(env):
            # FC-41.4: the person is on their own machine, where the host half of the Kubernetes setup lives; it names the action and runs it, so no kubectl or helm text is printed here.
            return KUBERNETES_HOST_RESUME_COMMAND if resume else "forgecommand setup kubernetes"
        if container_mode(env):
            # FC-41.3a2: the person is at the host, outside the container, so the command is the host's `docker compose exec`, with the same project rule as the steps.
            return f"{host_compose_command(env)} exec forgecommand forgecommand setup wizard" + (" --resume" if resume else "")
        extra = (["--state-root", str(self.state_root)] if self.custom_state_root else [])
        installed = installed_launcher(env)
        if installed is not None:
            return " ".join([shlex.quote(installed), "setup", "wizard", *(["--resume"] if resume else []), *map(shlex.quote, extra)])
        installer = env.get(INSTALLER_VARIABLE, "")
        if installer and os.path.isabs(installer) and os.path.isfile(installer) and "\n" not in installer:
            # install.sh resumes by itself when a record exists and it is given no wizard arguments.
            arguments = ([*(["--resume"] if resume else []), *extra]) if extra else []
            return " ".join([shlex.quote(installer), *(["--", *map(shlex.quote, arguments)] if arguments else [])])
        found = shutil.which(LAUNCHER_NAME, path=env.get("PATH"))
        # Inside a virtual environment the short name is not on a new shell's PATH, so the environment's own full path is printed.
        in_venv = found is not None and (Path(found).parent.parent / "pyvenv.cfg").is_file()
        name = os.path.abspath(found) if in_venv and found else LAUNCHER_NAME
        return " ".join([shlex.quote(name), "setup", "wizard", *(["--resume"] if resume else []), *map(shlex.quote, extra)])

    def _controller_command(self, *words: str) -> str:
        """P4-07: a controller command as the person types it where setup ran: the launcher (native), the host's ``docker compose exec`` (container)."""
        env = self.runner.environment
        from .workstation_setup import container_mode, host_compose_command
        if container_mode(env):
            return " ".join([host_compose_command(env), "exec forgecommand forgecommand", *words])
        installed = installed_launcher(env)
        if installed is None:
            found = shutil.which(LAUNCHER_NAME, path=env.get("PATH"))
            in_venv = found is not None and (Path(found).parent.parent / "pyvenv.cfg").is_file()
            name = os.path.abspath(found) if in_venv and found else LAUNCHER_NAME
        else:
            name = installed
        return " ".join([shlex.quote(name), *words])

    def dashboard_sentence(self) -> str:
        """P4-07: where the dashboard is, from the listener's own record; plainly says so when the listener is off (nothing is read from controller.json)."""
        if self.next_dashboard:
            return self.next_dashboard
        listener: dict = {}
        try:
            from .config import Settings
            from .intents import api_listener_status
            from .workstation_setup import xdg_paths
            settings = Settings.from_root(xdg_paths(self.runner.environment)[0].parent)
            listener = api_listener_status(Path(settings.database).parent)
        except Exception:        # noqa: BLE001 - an unreadable record is "no address", never a failed Complete
            listener = {}
        doctor = f"`{self._controller_command('doctor')}`"
        running = bool(listener.get("enabled"))
        known = (listener.get("allowed_origins") or []) if running else []
        origin = next((item for item in known if isinstance(item, str) and len(item) <= 100), None)
        address = listener.get("address") if running else None
        if running and listener.get("tls_problem"):
            return (f"The browser listener is not serving https yet: {clean(str(listener['tls_problem']))} Nothing is served over plain HTTP in its place. "
                    f"{doctor} shows its state.")
        if running and listener.get("tls") and isinstance(address, str) and address and len(address) <= 100:
            from .visibility import https_address
            origin = https_address(address, listener.get("tls_names") or [])      # Sol S8: the confirmed https address first, before any retained origin
        if origin is None and isinstance(address, str) and address and len(address) <= 100:
            from .visibility import https_address
            # no browser address was allowed: the page is served on the listener's own address (https, at the first confirmed name, when the controller serves https itself)
            origin = https_address(address, listener.get("tls_names") or []) if listener.get("tls") else f"http://{address}"
        if origin and listener.get("waiting_for_token"):
            return f"Then open the dashboard: {clean(origin)}. It answers once someone has a way to sign in; {doctor} names the command that gives one."
        if origin:
            return f"Then open the dashboard: {clean(origin)}"
        # Allowing an address does not start the listener (that is the service's --api-listen): `setup api-listener` or the wizard's own remote-dashboard step turns it on.
        asked = self.answers is not None and self.answers.inputs.get("configure", {}).get("dashboard_port") is not None
        if asked:
            return ("This setup asked for a dashboard port, but no dashboard address is recorded and the browser listener is not running on this controller, "
                    f"so this is not expected. {doctor} shows its state and what to run.")
        from .workstation_setup import container_mode
        # (`setup api-listener` changes the service unit the wizard wrote, so it is offered only where setup wrote one: a native install)
        listener = "" if container_mode(self.runner.environment) else f"run `{self._controller_command('setup', 'api-listener', '--plan')}`, or "
        return (f"No dashboard address is recorded: the browser listener is not running on this controller, which is expected because this setup did not ask for one. "
                f"{doctor} shows its state. To let other machines reach the dashboard, {listener}run the setup wizard again and answer yes "
                "when it asks to open the sign-in page.")

    def say_next_steps(self) -> None:
        """P4-07: after Complete, what to do next: the two resume commands and the dashboard address.  Nothing is run for the person.  The Kubernetes pod's own wizard
        stays silent (its host half prints this, with the kubectl form)."""
        from .workstation_setup import kubernetes_mode
        if kubernetes_mode(self.runner.environment) and not self.next_commands:
            return
        after = self.dashboard_sentence()
        if self.next_commands:      # (the Kubernetes host half: the pod's switches are not read from here)
            lead, commands = "Next: if the controller is paused or its workers are drained, these commands start work:", self.next_commands
        else:
            both = (self._controller_command("resume"), self._controller_command("workers", "resume"))
            found = read_switches(self.runner.capture)
            if found is None:
                lead, commands = "Next: setup could not read whether the controller is paused or its workers are drained. If either is, these commands start work:", both
            else:
                from .operator_commands import reason_argument
                from .qualification_run import switch_words
                paused, drained, stopped = found
                commands = tuple(command for command, on in zip(both, (paused, drained), strict=True) if on)
                if stopped:
                    commands = (self._controller_command("clear-emergency-stop", reason_argument("clear")), *commands)
                if not commands:
                    words = switch_words(*found)
                    self.say(words)
                    self.say(after)
                    self.summary_after = f"{words} {after}"
                    return
                lead = f"Next: {switch_words(*found)} When it is safe to start work, run:"
        self.lead_in, self.next_commands, self.summary_after = lead, tuple(commands), after
        self.say(lead)
        self.command_block(*commands)
        self.say(after)

    def not_complete_text(self) -> str:
        """The reason on the closing "Not complete" line after a step stopped the run.  The engine's is general; the Kubernetes host half says where it stopped and what is finished."""
        return "setup is not complete."

    def resume_command(self) -> str:
        return self._command(resume=True)

    def start_command(self) -> str:
        return self._command(resume=False)

    def _read_edited(self, prompt: str) -> tuple[tuple[str, int] | None, str]:
        """R21-WIZARD-INPUT: one line from the terminal, with line editing.  The rows above the prompt's last row are written here; the last row goes to
        the line editor, which then knows where the answer begins, so no key moves or erases back over the prompt."""
        drawn = None
        rows = prompt
        if self.look.styled and self.framed:
            rows, last, trailing = self.look.prompt_rows(prompt)
            drawn = (last, trailing)
        start = rows.rfind("\n") + 1
        self.out.write(rows[:start])
        self.out.flush()
        try:
            line = read_edited_line(_editor_prompt(rows[start:]))
        except KeyboardInterrupt:
            self.out.write("\n")             # the editor shows no ^C and leaves the cursor on the answer's row
            self.out.flush()
            raise
        return drawn, line

    def ask(self, prompt: str, *, back: bool = False, mark: bool = False) -> str:
        """One line from the person.  With ``back`` set (a question of a step), the word ``back`` returns to the step's first question."""
        if self.replaying:
            raise _ReplayNeedsAnswer()
        if self.answers is None and not self.interactive:
            raise NeedsInteractive("This step asks a question, so it needs a terminal (or an answers file).")
        prompt = clean(prompt)
        if mark:
            prompt = self.look.mark_choices(prompt)       # the typed words (yes, no, delete) in orange; marked after the prompt was cleaned of control bytes
        if self.read_line is None and self.interactive:
            # Before the prompt is drawn, never after: whoever (or whatever) answers as soon as the prompt appears must not have the answer thrown away.
            discard_typed_ahead()
        if self.read_line is None and self.interactive and self.answers is None and _load_line_editor(self.out):
            drawn, line = self._read_edited(prompt)
        else:
            drawn = self._draw_prompt(prompt)
            if self.read_line is not None:
                line = self.read_line("" if drawn else prompt)
            else:
                if not drawn:
                    self.out.write(prompt)
                    self.out.flush()
                line = sys.stdin.readline()
                if line == "":
                    raise EOFError
                line = line.rstrip("\n")
        if drawn:
            self._redraw_prompt(drawn, line)
        if back and self.back_enabled and line.strip().lower() == "back":
            raise _Back()
        return line

    def ask_yes_no(self, prompt: str, *, default: bool | None = None, exact: bool = False, back: bool = False) -> bool:
        """A yes or no that never guesses: anything it does not know is asked again.  ``exact`` accepts only the whole word yes."""
        while True:
            reply = self.ask(prompt, back=back, mark=True).strip().lower()
            if not reply and default is not None:
                return default
            if reply in (("yes",) if exact else ("y", "yes")):
                return True
            if reply in ("n", "no"):
                return False
            self.say("Please type the whole word yes, or no." if exact else "Please type yes or no.")

    def ask_secret(self, prompt: str, *, back: bool = False) -> str:
        if self.replaying:
            raise _ReplayNeedsAnswer()
        if not self.interactive:
            raise NeedsInteractive("This step needs a secret, which is typed at a hidden prompt at a terminal.")
        # The framed rows are handed to the hidden read instead of being drawn first: it writes them only after echo is off, so nothing typed early shows.
        drawn, shown = None, clean(prompt)
        if self.look.styled and self.framed:
            shown, last, trailing = self.look.prompt_rows(shown)
            drawn = (last, trailing)
        if self.read_secret is not None:
            secret = self.read_secret(shown)
        elif drawn:
            secret = getpass.getpass(shown, stream=self.out)
        else:
            secret = getpass.getpass(shown)
        if drawn:
            self._redraw_prompt(drawn, None)
        if back and self.back_enabled and secret.strip().lower() == "back":
            raise _Back()
        return secret


BACK_LINE = "Type back at any question to start this step again."


class _ReplayNeedsAnswer(BaseException):
    """A quiet re-check of an earlier step reached a question its kept answers do not cover: the step is asked normally instead."""


class _Back(BaseException):
    """The person typed ``back`` at a question: the step's questions start again, with their earlier answers as the defaults."""


class StepContext:
    """What a step sees: its answers, the person's confirmation, and the only ways to run a command."""

    def __init__(self, session: Session, step: Step) -> None:
        self._session = session
        self.step = step
        self.given: dict[str, str | int | bool] = {}
        self.person_confirmed = False
        self._named_confirmed: frozenset[str] = frozenset()      # connection ids the answers file named exactly for this step (FC-HEADLESS-CONFIRM)
        self._shared_keys: set[str] = set()
        self.previous: dict[str, str | int | bool] = {}
        self._said_once: set[str] = set()
        self._consent_keys: set[str] = set()      # R16: given keys that hold a yes to a change; never kept in the resume record
        self._names_at_start = session.names.copy()
        self._cleared: dict[str, str | int | bool] = {}      # answers a change dropped, still offered as defaults after ``back``
        self._undone_names: dict[str, str] = {}              # names chosen in an attempt that ``back`` ended, offered again as the default
        self._attempt_offers: dict[str, str | None] = {}     # offers that ``back`` withdraws: key -> what it held before

    def restart_questions(self) -> None:
        """After ``back``: forget this attempt's answers, names and unfinished choices, but offer them again as defaults (Enter keeps them)."""
        session = self._session
        undone = {key: value for key, value in session.names.items() if self._names_at_start.get(key) != value}
        session.names.clear()
        session.names.update(self._names_at_start)
        for key, before in self._attempt_offers.items():
            if before is None:
                session.offered.pop(key, None)
            else:
                session.offered[key] = before
        self._attempt_offers.clear()
        self._undone_names.update(undone)
        self.previous = {**self.previous, **undone, **self._cleared, **self.given}
        self.clear_inputs()
        self._cleared.clear()
        self.withdraw_confirmation()

    def forget(self, key: str) -> None:
        """Drop an answer for good: it is not offered as a default again (for example the name of something just retired or removed)."""
        for held in (self.given, self.previous, self._cleared, self._undone_names):
            held.pop(key, None)

    def offer_for_attempt(self, key: str, value: str) -> None:
        """An offer that stands on this attempt's answers only (not on a change already made): ``back`` withdraws it."""
        self._attempt_offers.setdefault(key, self._session.offered.get(key))
        self.offer(key, value)

    def later_steps(self) -> list[str]:
        """The names of the steps this run still has after this one."""
        names = [step.name for step in ordered_steps(self._session.steps)]
        return names[names.index(self.step.name) + 1:] if self.step.name in names else []

    def kept_answers(self) -> dict[str, str | int | bool]:
        """R16: this step's non-secret answers for the resume record: never a consent, never a secret, only keys and values the record accepts."""
        return {key: value for key, value in self.given.items()
                if key not in self._consent_keys and _INPUT_KEY.fullmatch(key) and not _secret_like(key)
                and ((isinstance(value, str) and len(value) <= _MAX_TEXT and not _CONTROL.search(value)) or (isinstance(value, (bool, int)) and abs(value) < 2**31))}

    def say(self, text: str) -> None:
        self._session.say("  " + text)

    def show_consent(self, summary: str, steps: list[str], *, safety: tuple[str, ...] = (), kept_plan: object = None) -> None:
        """The one layout that comes before every yes or no (defect 9): a one-line summary, the numbered steps (one short plain line each, no paths, digests or
        commands: those stay in the kept plan file), at most two safety lines.  ``confirm_plan`` then draws the break and the ask."""
        self.say(summary)
        for number, line in enumerate(steps, 1):
            self.say(f"  {number}. {line}")
        for line in safety[:2]:
            self.say(line)
        if kept_plan is not None:
            self.say(f"The full plan, with its commands, paths and digest, is kept in {clean(kept_plan)} (readable only by you).")

    def say_once(self, text: str) -> None:
        """An explanation that is said the first time the step runs and not again when the person retries or changes the answer."""
        if text not in self._said_once:
            self._said_once.add(text)
            self.say(text)

    def note_first_activation(self) -> None:
        """QF-1: report and store the time from the start of setup to the first activation (once)."""
        self._session.note_first_activation()

    def note_qualified_fleet(self, fleet_id: str) -> None:
        """The qualification runs for this Fleet passed in this run (see ``ResumeRecord.last_qualified_fleet``)."""
        self._session.qualified_fleet = fleet_id if _is_record_name(fleet_id) else ""

    def say_commands(self, *commands: str) -> None:
        """Commands after the sentence that introduces them, as a code block (see ``Session.command_block``)."""
        self._session.command_block(*commands)

    def warn(self, text: str) -> None:
        """A line the person must not miss (see ``Look.warning``)."""
        self._session.say("  " + self._session.look.warning(text))

    @property
    def environment(self) -> dict[str, str]:
        """The environment the wizard's commands run with (a copy)."""
        return self._session.runner.environment

    @property
    def model_service(self) -> Any:
        """USE-06: the seam that finds the service of a model server on this machine and writes and starts its user unit (None: the check is not made here)."""
        return self._session.model_service

    def offer(self, key: str, value: str) -> None:
        """Offer a non-secret answer of this step to later steps as a suggestion only."""
        self._session.offered[key] = value

    def offered(self, key: str) -> str | None:
        return self._session.offered.get(key)

    def given_in_file(self, step: str, key: str) -> str | int | bool | None:
        """An answer an answers file gives to a named step (for a suggestion), or None when there is no file or no such answer."""
        return None if self._session.answers is None else self._session.answers.inputs.get(step, {}).get(key)

    def clear_inputs(self) -> None:
        self._cleared.update(self.given)
        for key in self._shared_keys:
            self._session.shared.pop(key, None)
        self._shared_keys.clear()
        self.given.clear()

    @property
    def upgrading(self) -> bool:
        """True when this run is an Upgrade of an earlier install: the model servers already declared are kept as they are."""
        return self._session.existing_choice == "upgrade"

    @property
    def resuming(self) -> bool:
        """True when this run continues an earlier one (``--resume``): the earlier run's answers are known, and what it left in place is read live."""
        return self._session.resume is not None

    @property
    def from_file(self) -> bool:
        """True when this run reads an answers file instead of asking a person."""
        return self._session.answers is not None

    def choice(self, key: str, prompt: str, *, default: bool = False, also_from: str | None = None, fresh: bool = False) -> bool:
        """A yes/no answer shared by several steps: asked once per run, or read from the answers file (this step's inputs, then ``also_from``'s).

        A missing answer is the default, never a stop, so an optional part of setup is off unless it is asked for.  Only a real true or false is read.
        ``fresh`` is for a yes that turns something on (ECO-D-249): an earlier answer is never reused or offered as the default, so it is asked every time.
        """
        session = self._session
        if fresh:
            session.shared.pop(key, None)
        elif key in session.shared:
            self.given[key] = bool(session.shared[key])
            return bool(session.shared[key])
        if not fresh and session.replaying and isinstance(self.given.get(key), bool):       # R16: the choice the person made in the earlier run
            kept = bool(self.given[key])
            session.shared[key] = kept
            self._shared_keys.add(key)
            return kept
        if session.answers is not None:
            found = session.answers.inputs.get(self.step.name, {}).get(key)
            if found is None and also_from is not None:
                found = session.answers.inputs.get(also_from, {}).get(key)
            if found is not None and not isinstance(found, bool):
                raise WizardError(f"The answer {key!r} in the answers file must be exactly true or false.")
            result = default if found is None else found
        else:
            before = self.previous.get(key)
            if isinstance(before, bool) and not fresh:
                default = before
            result = session.ask_yes_no(f"{prompt} [{'yes' if default else 'no'}]: ", default=default, back=True)
        session.shared[key] = result
        self._shared_keys.add(key)
        self.given[key] = result
        return result

    def word_choice(self, key: str, options: Sequence[str], ask: Callable[[str], str], *, default: str, also_from: str | None = None) -> str:
        """A one-word choice shared by several steps: asked once per run (``ask`` gets the earlier answer as its default), or read from the answers file
        (this step's inputs, then ``also_from``'s).  A missing answer in a file is ``default``; a word outside ``options`` is refused."""
        session = self._session
        if key in session.shared:
            self.given[key] = str(session.shared[key])
            return str(session.shared[key])
        if session.replaying and self.given.get(key) in options:       # R16: the choice the person made in the earlier run (--resume does not ask it again)
            kept = str(self.given[key])
            session.shared[key] = kept
            self._shared_keys.add(key)
            return kept
        if session.answers is not None:
            found = session.answers.inputs.get(self.step.name, {}).get(key)
            if found is None and also_from is not None:
                found = session.answers.inputs.get(also_from, {}).get(key)
            result = default if found is None else str(found)
        else:
            before = self.previous.get(key)
            result = ask(str(before) if isinstance(before, str) and before in options else default)
        if result not in options:
            raise WizardError(f"The answer {key!r} must be one of: {', '.join(options)}. Nothing was changed.")
        session.shared[key] = result
        self._shared_keys.add(key)
        self.given[key] = result
        return result

    def change_shared_word(self, key: str, word: str) -> None:
        """Replace a shared one-word choice for the rest of this run (the person left the path at a later step)."""
        self._session.shared[key] = word
        self.given.pop(key, None)

    @property
    def at_terminal(self) -> bool:
        """True when a person answers prompts (not an answers file, not a run without a terminal)."""
        return self._session.answers is None and self._session.interactive

    def reused(self, key: str, default: str) -> str:
        """A name asked for once elsewhere: an explicit answers-file value wins, then a name chosen earlier in this run, then ``default``.  Never prompts."""
        if key in self.given:
            return str(self.given[key])
        session = self._session
        found = session.answers.inputs.get(self.step.name, {}).get(key) if session.answers is not None else None
        chosen = str(found) if found is not None else session.names.get(key, self._undone_names.get(key, default))
        self.given[key] = chosen
        return chosen

    def explicit(self, key: str) -> str | None:
        """The name an answers file, an earlier choice in this run or this step already gave for ``key``; ``None`` when nothing did.  Never prompts."""
        if key in self.given:
            return str(self.given[key])
        session = self._session
        found = session.answers.inputs.get(self.step.name, {}).get(key) if session.answers is not None else None
        return str(found) if found is not None else session.names.get(key)

    def set_name(self, key: str, name: str) -> None:
        self._session.names[key] = name

    def request_host_action(self, action: str) -> None:
        """FC-41.4: record the one named host action (``HOST_ACTIONS``) this run is stopping for; the record carries it to the host half.  Anything else is refused."""
        if action not in HOST_ACTIONS:
            raise WizardError(f"{action!r} is not a host action this wizard knows, so nothing was recorded.")
        self._session.pending_host_action = action

    @property
    def declined_agent_tool(self) -> str:
        """The ``source_sha256`` of the candidate agent tool declined earlier ("" when none); kept in the resume record."""
        return self._session.declined_agent_tool

    @declined_agent_tool.setter
    def declined_agent_tool(self, sha: str) -> None:
        self._session.declined_agent_tool = sha

    def value(self, key: str, prompt: str, *, default: str | None = None, remembered: Callable[[str], str | None] | None = None) -> str | int | bool:
        """A non-secret answer: asked once per attempt, or read from the answers file; recorded in the step's digest.

        An earlier answer (a resume, or ``back``) is offered instead of ``default``.  Where what is a valid answer depends on facts of now (a number in a
        list, a free name), ``remembered`` says what the earlier answer is worth as an answer to the question as asked: the default to show, or None to keep
        ``default``."""
        if key in self.given:
            return self.given[key]
        session = self._session
        if session.answers is not None:
            found = session.answers.inputs.get(self.step.name, {}).get(key)
            if found is None:
                raise NeedsInteractive(f"The answers file has no answer {key!r} for this step.")
            self.given[key] = found
            return found
        before = self.previous.get(key)
        if isinstance(before, str) and before:
            default = (before if remembered is None else remembered(before)) or default
        suffix = f" [{clean(default)}]" if default else ""
        while True:
            reply = session.ask(f"{prompt}{suffix}: ", back=True).strip()
            reply = reply or (default or "")
            if reply:
                self.given[key] = _short_text(reply, "The answer")
                return self.given[key]
            session.say("An answer is needed here.")

    def typed_word(self, key: str, prompt: str, is_valid: Callable[[str], bool], allowed: str, *, default: str | None = None,
                   remembered: Callable[[str], str | None] | None = None) -> str:
        """``value`` for a typed word with a short list of allowed answers: at a terminal a word that fails ``is_valid`` (given lower case) is asked again, with
        ``allowed`` in one line.  From an answers file the word is returned as it is, so the step refuses it as before (asking again would wait for nobody)."""
        while True:
            reply = str(self.value(key, prompt, default=default, remembered=remembered))
            if is_valid(reply.strip().lower()) or not self.at_terminal:
                return reply
            self.say(f"Please type {allowed}.")
            self.forget(key)

    def checked_value(self, key: str, prompt: str, problem: Callable[[str], str | None], *, default: str | None = None) -> str | int | bool:
        """``value`` for a number, a path or an address: at a terminal an answer for which ``problem`` returns a line is asked again after that one line.
        From an answers file the answer is returned as it is, so the step refuses it as before."""
        while True:
            reply = self.value(key, prompt, default=default)
            line = problem(str(reply)) if isinstance(reply, str) else None
            if line is None or not self.at_terminal:
                return reply
            self.say(line)
            self.forget(key)

    def secret(self, prompt: str) -> Secret:
        """A secret, from a hidden prompt only.  It is returned to the step and kept nowhere (not in ``given``, not on retry)."""
        if self._session.answers is not None:
            raise NeedsInteractive("This step needs a secret, which is typed at a hidden prompt and never read from a file.")
        reply = self._session.ask_secret(f"{prompt} (typing is hidden): ", back=True)
        if not reply:
            raise WizardError("A value is needed here.")
        return Secret(reply)

    def read_json(self, args: Sequence[str]) -> CommandOutcome:
        """A read-only command with ``--json``.  Facts come from calls like this, never from the record."""
        return self._session.runner.capture(args)

    def passthrough(self, args: Sequence[str]) -> CommandOutcome:
        """A command with no plan of its own: run with the person's terminal, no ``--yes``, so its own confirmation is the one answered.

        In answers mode there is no terminal; with an explicit ``true`` for this step the wizard answers the command's own prompt, once.
        """
        if self._session.answers is None:
            session = self._session
            session.out.flush()
            framed = session.look.styled and session.framed
            session.runner.child_sink = session.show_child if framed else None
            try:
                return session.runner.passthrough(args)
            finally:
                session.runner.child_sink = None
        if not self.person_confirmed:
            raise NeedsInteractive("This step changes something and needs your confirmation.")
        return self._session.runner.capture(args, answer_yes=True, as_json=False)

    def defer_passthrough(self, args: Sequence[str]) -> list[str]:
        """QF-4b: the same authority check as ``passthrough``, but the command is returned to run later (with ``run_together``) instead of run now."""
        if self._session.answers is not None and not self.person_confirmed:
            raise NeedsInteractive("This step changes something and needs your confirmation.")
        return list(args)

    def run_together(self, jobs: Sequence[Any], limit: int) -> dict[str, int]:
        """QF-4b: run commands collected with ``defer_passthrough`` at the same time (see ``setup_wizard_parallel``); raises one WizardError naming each that failed."""
        from .setup_wizard_parallel import run_together
        self._session.out.flush()
        return run_together(self._session.runner, jobs, limit, self.say)

    @property
    def state_root(self) -> Path:
        """The wizard's own folder (the record lives here); a step may keep a private file of its own beside the record."""
        return self._session.state_root

    @property
    def resume_command(self) -> str:
        return self._session.resume_command()

    def run_confirmed(self, args: Sequence[str]) -> CommandOutcome:
        """A command that has no plan digest or terminal question of its own (it only appends what the person just saw): run after their yes on this step.

        The yes is the wizard's own ``confirm_plan`` screen (or the answers file's explicit true).  Never ``--yes``.
        """
        if not self.person_confirmed:
            raise WizardError("The wizard will not run this command until you have said yes to what it will do.")
        return self._session.runner.capture(args)

    def run_secret_command(self, args: Sequence[str], secret: Secret) -> CommandOutcome:
        """Run a command that reads a secret on its standard input (for example storing a key by name)."""
        return self._session.runner.capture(args, secret=secret)

    def confirm_plan(self, question: str, *, exact: bool = False, answer_key: str | None = None, verb: str = "apply it",
                     yes_does: str | None = None, no_does: str | None = None) -> bool:
        """After a step has shown a plan: the person's yes to exactly what was shown, which is what ``apply_plan`` needs.

        Interactively the person types yes at the wizard's own prompt (anything else is no).  An answers file never saw the plan, so it
        needs the explicit ``true`` for this step; without it the run stops here with the interactive command to resume.  ``exact`` accepts
        only the whole word yes (for an act of authority such as activation).  ``answer_key`` names an input of this step that an answers file may
        set to exactly ``true`` instead (the confirmation of the step name counts as well); any other value for it is refused.
        """
        session = self._session
        if session.answers is not None:
            said = session.answers.inputs.get(self.step.name, {}).get(answer_key) if answer_key else None
            if said is not None and said is not True and said is not False:
                raise WizardError(f"The answer {answer_key!r} in the answers file must be exactly true or false.")
            if said is not True and not session.answers.confirmed(self.step.name):
                if answer_key:
                    raise NeedsInteractive(f'the answers file does not say true for "{answer_key}" in the inputs of this step, so nothing was changed.')
                raise NeedsInteractive("the answers file does not say true to apply this step's plan.")
            if answer_key:
                self.given[answer_key] = True
                self._consent_keys.add(answer_key)
            self.person_confirmed = True
            return True
        session.say()
        session.say("── Your answer " + "─" * 40 if session.look.styled else "-- Your answer " + "-" * 40)
        session.say(f"  yes: {yes_does or verb}")
        session.say(f"  no:  {no_does or 'stop here; nothing more is changed'}")
        self.person_confirmed = session.ask_yes_no(f"{question} Type yes to {verb}, or no to stop: ", exact=exact, back=True)
        return self.person_confirmed

    def confirm_each(self, question: str, answer_key: str, *, verb: str = "apply it") -> bool:
        """The person's yes to ONE change, for a step that makes several (FC-41.1g R1).  Unlike ``confirm_plan`` the step's own confirmation never counts:
        an answers file must say exactly ``true`` for ``answer_key`` (a missing or false one stops the run here, changing nothing for this change).  Any earlier
        authorisation is cleared first; the caller clears this one with ``withdraw_confirmation`` as soon as the change has been made."""
        session = self._session
        self.person_confirmed = False
        if session.answers is not None:
            said = session.answers.inputs.get(self.step.name, {}).get(answer_key)
            if said is not None and said is not True and said is not False:
                raise WizardError(f"The answer {answer_key!r} in the answers file must be exactly true or false.")
            if said is not True:
                raise NeedsInteractive(f'the answers file does not say true for "{answer_key}" in the inputs of this step, so nothing was changed for it.')
            self.given[answer_key] = True
            self._consent_keys.add(answer_key)
            self.person_confirmed = True
            return True
        self.person_confirmed = session.ask_yes_no(f"{question} Type yes to {verb}, or no to stop: ", back=True)
        return self.person_confirmed

    def withdraw_confirmation(self) -> None:
        """Clear the authorisation, so that a later change in the same step needs its own yes."""
        self.person_confirmed = False
        self._named_confirmed = frozenset()

    def confirm_named(self, answer_key: str, expected: Sequence[str], *, what: str, many: bool = False) -> None:
        """FC-HEADLESS-CONFIRM: an answers file confirms a change that a command normally confirms at a terminal only by naming the exact connection id(s).

        ``expected`` are the ids the step is about to act on.  A missing answer stops the run (``NeedsInteractive``) naming the key and the id to give; any other
        value (``true``, another id, a list where one id is expected, an id the step is not acting on, an empty text) is refused (``WizardError``).  Either way
        nothing has been changed.  A good answer authorises ``run_answers_confirmed`` for exactly those ids until ``withdraw_confirmation``.
        """
        self._named_confirmed = frozenset()
        want = list(dict.fromkeys(expected))
        if not want:
            return
        step = self.step.name
        shown = ", ".join(f'"{clean(item)}"' for item in want)
        example = f'"{answer_key}": ' + (f'"{clean(want[0])}"' if len(want) == 1 else "[" + ", ".join(f'"{clean(item)}"' for item in want) + "]") if many else f'"{answer_key}": "{clean(want[0])}"'
        session = self._session
        if session.answers is None:
            raise WizardError("The wizard confirms this change only from an answers file or at a terminal, so nothing was changed.")
        said = session.answers.inputs.get(step, {}).get(answer_key)
        if said is None:
            raise NeedsInteractive(f'the answers file does not confirm {what}, so nothing was changed. To confirm it, give {example} in the inputs of the "{step}" step '
                                   "(or run this step at a terminal and answer its question).")
        named: list[str]
        if isinstance(said, str):
            named = [said]
        elif many and isinstance(said, (tuple, list)) and said and all(isinstance(item, str) for item in said):
            named = list(said)
        else:
            raise WizardError(f'The answer "{answer_key}" in the answers file must be the exact connection id{" (or a list of ids)" if many else ""} it confirms: {shown}. '
                              f"Yes, true, a number, a list or an empty text is not enough. Nothing was changed. Give {example}.")
        if len(named) != len(set(named)):
            raise WizardError(f'The answer "{answer_key}" names a connection more than once. Nothing was changed. Give {example}.')
        extra = [item for item in named if item not in want]
        if extra or (not many and named != want):
            raise WizardError(f'The answer "{answer_key}" names {", ".join(repr(clean(item)[:60]) for item in named)}, but this step is acting on {shown}. '
                              f"The answers file confirms only the exact connection id. Nothing was changed. Give {example}.")
        absent = [item for item in want if item not in named]
        if absent:
            raise NeedsInteractive(f'the answers file does not name every connection this step will change ({", ".join(repr(clean(item)) for item in absent)} is missing), so nothing was changed. Give {example}.')
        self.given[answer_key] = ", ".join(named)
        self._consent_keys.add(answer_key)
        self._named_confirmed = frozenset(named)

    def run_answers_confirmed(self, args: Sequence[str], connection_id: str) -> CommandOutcome:
        """FC-HEADLESS-CONFIRM: run ``models add`` / ``jobs assign`` for ``connection_id`` with ``--yes`` and the reason "confirmed by answers file", captured, no terminal.

        Refused unless ``confirm_named`` has just recorded the exact id for this step (``withdraw_confirmation`` clears it).  This is the only path that passes ``--yes``.
        """
        if self._session.answers is None or connection_id not in self._named_confirmed:
            raise WizardError("The wizard will not run this command until the answers file has named the exact connection id it confirms. Nothing was changed.")
        if tuple(args[:2]) not in (("models", "add"), ("jobs", "assign")):
            raise WizardError("The wizard confirms only adding a model connection and assigning a job from an answers file. Nothing was changed.")
        return self._session.runner.capture_confirmed(args)

    def apply_plan(self, args: Sequence[str], plan_digest: str) -> CommandOutcome:
        """Run a command with ``--confirm DIGEST``, the digest of the plan the person saw.  Needs the person's yes on this step."""
        if not self.person_confirmed:
            raise WizardError("The wizard will not apply a plan until you have said yes to it.")
        if not _DIGEST.fullmatch(plan_digest):
            raise WizardError("The plan digest is not a 64-character hexadecimal value, so nothing was applied.")
        return self._session.runner.capture([*args, "--confirm", plan_digest])


def shown_output(outcome: CommandOutcome) -> str:
    if outcome.withheld:
        return "(the command's output was withheld because it repeated a secret)"
    text = clean((outcome.stderr or outcome.stdout).strip())
    return text[:SHOWN_OUTPUT_LIMIT]


class _Stop(Exception):
    """Ends the run at a step, with the reason line already said."""


def _persist(session: Session, record: ResumeRecord) -> None:
    record.declined_agent_tool = session.declined_agent_tool
    record.pending_host_action = session.pending_host_action
    try:
        write_record(session.state_root, record)
    except OSError:
        raise WizardError(f"The resume record could not be saved in {session.state_root}. Check that you can write there, "
                          "or choose another place with --state-root.") from None


def _safe_check(step: Step, context: StepContext) -> FactResult:
    try:
        return step.check(context)
    except NeedsInteractive:
        return FactResult(False, "This step cannot be checked without you.")
    except WizardError as exc:
        return FactResult(False, str(exc))
    except Exception as exc:  # noqa: BLE001 - a check that breaks is "not done", never "done"; only the class name is shown
        return FactResult(False, f"The check could not run ({type(exc).__name__}).")


def _stop_for_person(session: Session, number: int, total: int, why: str, commands: Sequence[str] = ()) -> _Stop:
    session.stop_reason = " ".join(clean(why).split())
    session.say(session.look.line("Needs you", why))
    session.say(f"Stopped at step {number} of {total}. Nothing after this step was run.")
    session.say("To continue at a terminal, run:")
    session.command_block(session.resume_command(), *commands)
    return _Stop()


def forget_resume_record(state_root: Path) -> None:
    """Remove the resume record and its digest note, nothing else: nothing the wizard set up is undone."""
    try:
        (state_root / RECORD_NAME).unlink(missing_ok=True)
        (state_root / (RECORD_NAME + DIGEST_NOTE_SUFFIX)).unlink(missing_ok=True)
    except OSError:
        raise WizardError(f"The resume record in {state_root} could not be removed. Check that you can write there.") from None


def _menu(session: Session, *, start_over: bool = True, change: bool = True, refused: bool = False) -> str:
    """The recovery menu, printed once.  The letters printed are the letters accepted (digits and the words are accepted too, unprinted); S is
    printed, in the list and in the prompt, only when start over is offered.  ``refused``: the step failed on an answer that was refused, so retry
    asks the question again (it returns "change") and the separate change row is left out."""
    look = session.look
    options = [("R", "retry", "check again and run this step again", ("1", "r", "retry"), "retry")]
    if refused:
        options = [("R", "retry", "type the refused answer again (the same answer would be refused again)", ("1", "r", "retry"), "change")]
    elif change:      # a step that asked nothing has no answer to change
        options.append(("C", "change the answer", "ask this step's questions again", ("2", "c", "change", "change the answer"), "change"))
    options.append(("X", "exit", "stop here (nothing is undone)", (str(len(options) + 1), "e", "x", "exit"), "exit"))
    if start_over:
        options.append(("S", "start over", "forget where you stopped (resume record only)", (str(len(options) + 1), "s", "start over", "start"), "start over"))
    letters = [option[0] for option in options]
    names = ", ".join(letters[:-1]) + f" or {letters[-1]}"
    session.say("What would you like to do?")
    for letter, label, explanation, _words, _choice in options:     # one row per option, each short enough for the frame: a wrapped row is what hid S on a terminal
        session.say(f"{look.key(letter, label, letter)} {look.hint(explanation)}" if look.styled else f"  {letter}) {label}: {explanation}")
    prompt = f"Choose {names}: "
    while True:
        reply = session.ask(prompt, back=True).strip().lower()
        for _letter, _label, _explanation, words, choice in options:
            if reply in words:
                return choice
        session.say(f"Please type {names}:")


def _given_this_run(session: Session, step: Step, context: StepContext) -> bool:
    file_inputs = session.answers.inputs.get(step.name, {}) if session.answers is not None else {}
    chosen = session.names                      # a name changed or a yes/no choice made earlier in this run; ``context.given`` is not read, because a check fills it with defaults and picks
    return any(key in file_inputs or key in chosen or key in session.shared for key in step.keep_or_change)


def _keep_or_change(session: Session, step: Step, context: StepContext, fact: FactResult) -> bool:
    """A step that finds a value of the person's own never passes silently on it (FC-49j).  Returns True when the person chose to change it (check again)."""
    if fact.nothing_found or _given_this_run(session, step, context):
        return False
    found = clean(fact.reason)
    if not context.at_terminal:
        session.say(f"Reused from an earlier run: {found}")
        return False
    session.say(f"Found: {found}")
    it, as_is = ("them", "as they are") if fact.several else ("it", "as it is")
    if getattr(step.change, "keep_only", False):
        session.say(f"Keep leaves {it} {as_is} and changes nothing. Change only tells you why {it} {'is' if it == 'it' else 'are'} kept and what setup offers instead; it changes nothing here.")
    else:
        session.say(f"Keep leaves {it} {as_is} and changes nothing. Change asks for a new value" + (" (the step shows exactly what it would replace and asks for your yes first)." if step.change else "."))
    while True:
        reply = session.ask(f"Keep {it}, or change {it}? [keep]: ", back=True).strip().lower()
        if reply in ("", "k", "keep", "keep it", "keep them"):
            return False
        if reply in ("c", "change", "change it", "change them"):
            break
        session.say("Please type keep (or k, or press Enter) or change (or c).")
    if step.change is None:
        context.clear_inputs()
        return True
    return step.change(context)


def _keep_answers(record: ResumeRecord, step: Step, context: StepContext) -> None:
    """R16: store this step's digest and its non-secret answers (never a consent) in the record."""
    record.digests[step.name] = input_digest(context.given)
    kept = context.kept_answers()
    if kept:
        record.answers[step.name] = kept
    else:
        record.answers.pop(step.name, None)


def _flush_quiet(session: Session) -> None:
    """Say once which earlier steps passed their quiet check, then forget them."""
    numbers, session.quiet_numbers = session.quiet_numbers, []
    if not numbers:
        return
    if len(numbers) == 1:
        text = f"Step {numbers[0]} is still done."
    elif numbers == list(range(numbers[0], numbers[-1] + 1)):
        text = f"Steps {numbers[0]} to {numbers[-1]} are still done."
    else:
        text = "Steps " + ", ".join(map(str, numbers)) + " are still done."
    session.say_wide(session.look.line("Done", text))


def _lower_first(text: str) -> str:
    """A sentence's first letter in lower case, to follow "but now" (a name or an acronym that starts the sentence is left as it is)."""
    return text[:1].lower() + text[1:] if len(text) > 1 and text[0].isupper() and text[1].islower() else text


def _quiet_pass(session: Session, record: ResumeRecord, step: Step, number: int, kept: dict[str, str | int | bool]) -> bool:
    """R16: check a step that was done before the stopped one again, quietly and from the answers the person gave then.  True: it is still done and nothing was asked.
    False: it is asked normally, after a plain line that says why.  The state is always read live; nothing here reuses a yes to a change."""
    context = StepContext(session, step)
    context.given.update(kept)
    session.replaying = session.muted = True
    try:
        fact: FactResult | None = _safe_check(step, context)
    except _ReplayNeedsAnswer:
        fact = None
    finally:
        session.replaying = session.muted = False
    if fact is not None and fact.done:
        _keep_answers(record, step, context)
        _note_done(session, step, number, skipped=fact.nothing_found)
        session.quiet_numbers.append(number)
        return True
    _flush_quiet(session)
    if fact is None:
        session.say_wide(session.look.line("Asking again", f"{clean(step.title)}. The answers kept from last time do not cover everything this step asks."))
    else:
        session.say_wide(session.look.badge_line("Changed", f"since you stopped: {clean(step.title)}"))
        session.changed_since[step.name] = _lower_first(clean(fact.reason))
    return False


def _run_step(session: Session, record: ResumeRecord, step: Step, number: int, total: int, replay: bool = False) -> None:
    look = session.look
    earlier = dict(session.resume.answers.get(step.name, {})) if session.resume is not None and session.answers is None else {}
    if replay and _quiet_pass(session, record, step, number, earlier):
        return
    _flush_quiet(session)
    session.say()
    if look.styled:
        session.show_header(number - 1, total)
        session.say(look.panel_top(f"STEP {number} OF {total}"))
        session.framed = True
        session.say(look.heading(clean(step.title)))
        session.say(look.hint(f"phase: {step.phase}"))
    else:
        session.say(look.heading(f"Step {number} of {total}: {clean(step.title)}"))
        session.say(f"Phase: {step.phase}")
    if step.asks_questions and session.answers is None and session.interactive:
        session.say(look.hint(BACK_LINE) if look.styled else BACK_LINE)
    record.reached_step = step.name
    session.logged_said = False
    session.position = f"Stopped at step {number} of {total}."
    _persist(session, record)
    context = StepContext(session, step)
    context.previous = earlier       # R16: the answers given in the earlier run are the defaults of any question this step asks again
    if step.needs_agent_program and session.answers is not None and session.answers.skip_agent_program and not _safe_check(step, context).done:
        # P3a: the answers file skips the agent tool; a step already done stays Done (the normal path below), any other is skipped, never recorded as done
        session.say(look.line("Skipped", "this step needs the agent tool, which this run leaves out (skip_agent_program in the answers file). Nothing was changed."))
        title = clean(step.title)
        if title not in session.skipped_steps:
            session.skipped_steps.append(title)
        return
    while True:
        session.back_enabled = session.answers is None
        try:
            _attempt_step(session, record, step, number, total, context)
            return
        except _Back:       # typed at any question of the step (its check, its change, its action or the menu): its questions start again
            context.restart_questions()
            session.say("Going back: this step's questions start again; press Enter to keep an earlier answer.")
        finally:
            session.back_enabled = False


def _attempt_step(session: Session, record: ResumeRecord, step: Step, number: int, total: int, context: StepContext) -> None:
    """One pass over a step from its first check: returns when it is done, raises to stop the run; ``back`` leaves it for ``_run_step`` to start again."""
    look = session.look
    asked = False
    while True:
        fact = _safe_check(step, context)
        if fact.done and step.keep_or_change and not asked:
            asked = True
            if _keep_or_change(session, step, context, fact):
                continue
        if fact.done:
            session.say(look.line("Done", clean(fact.reason)))
            _note_done(session, step, number, skipped=fact.nothing_found)
            _keep_answers(record, step, context)
            _persist(session, record)
            return
        if step.name in session.changed_since and not fact.plain:
            session.say(look.line("Not done", "This step was done when you stopped, but now " + _lower_first(clean(fact.reason))))
            del session.changed_since[step.name]
        else:
            session.say(look.line("Not done", clean(fact.reason)))
            session.changed_since.pop(step.name, None)
        not_done_reason = clean(fact.reason)
        if session.answers is not None and step.never_in_answers:
            raise _stop_for_person(session, number, total, "this step is never run from an answers file, because only a person at a terminal may do it.")
        context.person_confirmed = False
        if step.confirm is not None:
            if session.answers is not None:
                if not session.answers.confirmed(step.name):
                    raise _stop_for_person(session, number, total, f"the answers file does not say true to confirm this step ({clean(step.confirm)}).")
                context.person_confirmed = True
            else:
                session.say(clean(step.confirm))
                try:
                    go_ahead = session.ask_yes_no("Type yes to go ahead, or no to stop: ", back=True)
                except NeedsInteractive as exc:
                    raise _stop_for_person(session, number, total, clean(exc), getattr(exc, "commands", ())) from None
                if not go_ahead:
                    session.say(look.line("Stopped", "you chose not to go ahead. Nothing was changed by this step."))
                    session.say("To continue later, run:")
                    session.command_block(session.resume_command())
                    raise _Stop()
                context.person_confirmed = True
        failure = ""
        answer_refused = False
        try:
            step.act(context)
        except NeedsInteractive as exc:
            if session.pending_host_action:
                _persist(session, record)       # FC-41.4: the host half reads the named action from the record, so it is saved before the stop
            raise _stop_for_person(session, number, total, clean(exc), getattr(exc, "commands", ())) from None
        except WizardError as exc:
            failure = str(exc)
            answer_refused = isinstance(exc, AnswerRefused)
        except EOFError:
            raise       # the person's input ended at one of this step's questions: the run stops with the 'input ended; to continue, run' line, not as a broken step
        except Exception as exc:  # noqa: BLE001 - a step that breaks is a failed step; only the class name is shown, never its message (it may hold a secret)
            failure = f"The step stopped unexpectedly ({type(exc).__name__})."
        _keep_answers(record, step, context)
        _persist(session, record)
        try:
            fact = _safe_check(step, context)
        except _Back:
            if failure:
                session.say(look.line("Failed", clean(failure)))       # the check after a failed action asked again: why it failed is not lost
            raise
        if fact.done:
            session.say(look.line("Done", clean(fact.reason)))
            _note_done(session, step, number, skipped=fact.nothing_found)
            return
        shown = clean(failure or fact.reason)
        if failure and shown == not_done_reason:      # the reason was printed above: say it once
            session.say(look.line("Failed", "it is still not done, for the reason given above."))
        else:
            session.say(look.line("Failed", shown))
        standing = clean(fact.reason)
        if failure and standing and standing not in (shown, not_done_reason) and standing not in shown and not_done_reason not in shown:
            session.say(f"Where it stands: {standing}")
        if session.answers is not None or not session.interactive:
            session.stop_reason = " ".join(shown.split())
            session.say(f"Stopped at step {number} of {total}. To try again at a terminal, run:")
            session.command_block(session.resume_command())
            raise _Stop()
        try:
            choice = _menu(session, change=step.asks_questions, refused=answer_refused and step.asks_questions)
        except EOFError:
            choice = "exit"
        if choice == "exit":
            session.say(f"Stopped at step {number} of {total}. Nothing was undone.")
            session.say("To continue later, run:")
            session.command_block(session.resume_command())
            raise _Stop()
        if choice == "change":
            if step.change_after_failure is not None:
                step.change_after_failure(context)
            else:
                context.clear_inputs()
        if choice == "start over":
            if session.ask_yes_no("This removes only the wizard's resume record (nothing it set up is undone). Type yes to start over, or no to go back: ", back=True):
                forget_resume_record(session.state_root)
                session.say("The resume record is removed. To start again, run:")
                session.command_block(session.start_command())
                session.stop_headline, session.lead_in, session.summary_command = "The resume record is removed.", "To start again, run:", session.start_command()
                raise _Stop()


def _note_done(session: Session, step: Step, number: int = 0, skipped: bool = False) -> None:
    """Record a step that reached Done this run; ``skipped`` (an optional part the person did not choose: nothing to keep) is listed with "(skipped)" in the summary."""
    title = clean(step.title)
    if skipped and title not in session.skipped_titles:
        session.skipped_titles.append(title)
    if title not in session.done_this_run:
        session.done_this_run.append(title)
        if number:
            session.done_numbers[title] = number


def run_wizard(session: Session) -> int:
    """Run the steps; 0 only when the controller-backed completion check says setup is complete.  A pinned header's scroll region is always released."""
    code: int | None = None
    try:
        code = _run_wizard(session)
        return code
    finally:
        session.reset_screen()
        if session.alt_screen:
            session.leave_screen(clear=code == 0)     # 0 is a finished run; a stopped run or an error leaves the screen as it was
            session.print_summary()


def _run_wizard(session: Session) -> int:
    look = session.look
    steps = ordered_steps(session.steps)
    if look.styled:
        session.show_header(0, len(steps))
    else:
        session.say(look.welcome())
    if not steps:
        session.say("No setup steps are installed in this build yet, so nothing was checked or changed.")
        session.say(look.line("Not complete", "setup is not complete."))
        return EXIT_NOT_COMPLETE
    total = len(steps)
    session.declined_agent_tool = session.resume.declined_agent_tool if session.resume else ""
    record = ResumeRecord(digests=dict(session.resume.digests) if session.resume else {}, declined_agent_tool=session.declined_agent_tool)
    if session.resume is not None:
        record.install_started_at, record.install_seconds, record.first_activation_at = (session.resume.install_started_at, session.resume.install_seconds,
                                                                                          session.resume.first_activation_at)
        record.completed_at = session.resume.completed_at
    if not record.install_started_at:
        record.install_started_at = session.clock().astimezone(UTC).isoformat()      # set once, when the record is first created; a resume keeps it
    session.record = record
    quiet: set[str] = set()
    if session.resume is not None:
        record.answers = {name: dict(kept) for name, kept in session.resume.answers.items()}
        known = {step.name for step in steps}
        if session.resume.last_run_complete:
            # R19: the last run ended Complete, so nobody stopped anywhere: every step done then is checked again quietly, none is asked again unless it changed
            if session.answers is None:
                quiet = {step.name for step in steps if step.name in session.resume.digests}
            if len(quiet) == total:
                what = f"all {total} steps are checked again quietly."
            elif quiet:
                what = f"{len(quiet)} of the {total} steps are checked again quietly and the rest as before."
            else:
                what = "every step is checked again."
            session.say(f"Resuming. The last run finished setup; {what}")
        elif session.resume.reached_step in known:
            at = next(index for index, step in enumerate(steps, 1) if step.name == session.resume.reached_step)
            if session.answers is None:
                quiet = {step.name for step in steps[: at - 1] if step.name in session.resume.digests}      # done in the earlier run: checked again, not asked again
            if len(quiet) == at - 1 and quiet:
                what = f"{'Step 1 is' if at == 2 else f'Steps 1 to {at - 1} are'} checked again quietly; you continue at step {at}."
            elif quiet:
                what = f"{len(quiet)} of the {at - 1} earlier steps are checked again quietly and the rest as before; you continue at step {at}."
            else:
                what = f"Every step is checked again first; you continue at step {at}."
            session.say(f"Resuming. Last time you stopped at step {at} of {total}. {what}")
        else:
            session.say("Resuming. Every step is checked again first.")
    try:
        for number, step in enumerate(steps, 1):
            try:
                _run_step(session, record, step, number, total, replay=step.name in quiet)
            finally:
                if session.framed:
                    session.framed = False
                    session.say(look.panel_bottom())
        _flush_quiet(session)
    except _Stop:
        session.say()
        session.say(look.line("Not complete", session.not_complete_text()))
        return EXIT_NOT_COMPLETE
    except WizardError as exc:
        session.say()
        session.stop_reason = " ".join(clean(exc).split())
        session.say(look.line("Stopped", clean(exc)))
        session.say(look.line("Not complete", "setup is not complete."))
        return EXIT_NOT_COMPLETE
    except KeyboardInterrupt:
        session.interrupted()
        return EXIT_INTERRUPTED
    except EOFError:
        session.say()
        session.stop_reason = "input ended."
        session.say(look.line("Stopped", "input ended. To continue, run:"))
        session.command_block(session.resume_command())
        session.say(look.line("Not complete", "setup is not complete."))
        return EXIT_NOT_COMPLETE
    session.say()
    if session.skipped_steps:
        return _except_agent_tool(session, total)
    session.position = f"All {total} steps are done, but setup is not complete."
    if session.completion is None:
        session.say("Every step above is done, but the final check is not part of this build yet: it reads the active Fleet and its qualification "
                    "from the controller.")
        session.say(look.line("Not complete", "setup is not complete."))
        session.say("To check again, run:")
        session.command_block(session.resume_command())
        return EXIT_NOT_COMPLETE
    final = session.completion()
    if session.skipped_steps:
        return _except_agent_tool(session, total)      # P3b: the completion ran the pod's wizard, which skipped the agent-tool steps
    if final.done:
        if not record.completed_at:
            record.completed_at = session.clock().astimezone(UTC).isoformat()     # the next run of this release is then an earlier install, with its menu
        record.last_run_complete = True         # R19: a --resume after this run says it finished, never "you stopped at the last step"
        record.last_finished_at, record.last_qualified_fleet = session.clock().astimezone(UTC).isoformat(), session.qualified_fleet
        record.reached_step = record.reached_step or steps[-1].name
        try:
            _persist(session, record)
        except WizardError:
            pass        # the record is only a bookmark; setup is complete whether or not the note was saved
        session.show_header(total, total)
        session.position = "Setup is complete."
        session.stop_headline, session.lead_in = "Setup is complete.", "To check again, run:"
        session.say(look.line("Complete", clean(final.reason)))
        session.say_next_steps()
        return EXIT_COMPLETE
    session.say(look.line("Not complete", clean(final.reason)))
    session.say("To continue, run:")
    session.command_block(session.resume_command())
    return EXIT_NOT_COMPLETE


def _except_agent_tool(session: Session, total: int) -> int:
    """P3a: steps were skipped, so setup is never Complete and the completion check is not trusted.  One plain state, the skipped steps, one next step."""
    from .workstation_setup import kubernetes_mode
    look = session.look
    listed = session.skipped_detail or "; ".join(session.skipped_steps)
    session.position = "Set up except the agent tool."
    session.stop_headline = "Set up except the agent tool."
    session.stop_reason = f"skipped because they need the agent tool: {listed}."
    session.lead_in = "To finish, run:" if session.except_next else "To finish, give agent_program in the answers file, then run:"
    session.say(look.line("Set up except the agent tool", "every step that does not need the agent tool is done. Setup is not complete."))
    session.say(f"Skipped, because they need the agent tool: {listed}.")
    if session.except_next:
        session.say(session.except_next)
    elif kubernetes_mode(session.runner.environment):
        session.say("Next: copy the agent program into the pod as the agent-program step's hand-off says, give agent_program in the answers file, then run:")
    else:
        session.say("Next: give agent_program in the answers file (the agent-program step), then run:")
    session.command_block(session.resume_command())
    return EXIT_EXCEPT_AGENT_TOOL


# ----------------------------------------------------------------------------- the command line


def pending_host_action(*, state_root: str | None, out: TextIO | None = None, err: TextIO | None = None, env: Mapping[str, str] | None = None) -> int:
    """``forgecommand setup wizard --pending-host-action``: read only.  Prints one JSON line, ``{"pending_host_action": "<name>"}`` with a name from ``HOST_ACTIONS``, or ``null``
    when the record names none or does not exist.  It runs no step, checks nothing and writes nothing; a record that is not in the expected form is an error, never a guess."""
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    env = os.environ if env is None else env
    try:
        if state_root is None:
            from .workstation_setup import default_setup_state_root
            root = default_setup_state_root(env)
        else:
            root = Path(os.path.abspath(os.path.expanduser(state_root)))
        path = root / RECORD_NAME
        action = "" if not path.is_symlink() and not path.exists() else read_record(root).pending_host_action
    except WizardError as exc:
        print(f"{clean(exc)}", file=err)
        return EXIT_NOT_COMPLETE
    print(json.dumps({"pending_host_action": action or None}), file=out)
    return 0


def run_from_arguments(*, resume: bool, answers_path: str | None, plain: bool, state_root: str | None,
                       out: TextIO | None = None, err: TextIO | None = None, env: Mapping[str, str] | None = None,
                       steps: Sequence[Step] | None = None, completion: Callable[[], FactResult] | None = None,
                       interactive: bool | None = None, delete_data: bool = False, clock: Callable[[], datetime] | None = None,
                       start_over: bool = False) -> int:
    """``forgecommand setup wizard``.  Reads only its own files; imports no controller code.

    ``steps``, ``completion``, ``interactive`` and ``clock`` exist for tests; the command line never sets them.
    """
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    env = os.environ if env is None else env
    real_steps = steps is None
    from .workstation_setup import container_mode
    try:
        if state_root is None:
            from .workstation_setup import default_setup_state_root
            root = default_setup_state_root(env)
        else:
            root = Path(os.path.abspath(os.path.expanduser(state_root)))
        if start_over:
            forget_resume_record(root)
            print("The resume record is removed. Nothing the wizard set up was touched. To start again, run `forgecommand setup wizard`.", file=out)
            return 0
        answers = load_answers(Path(answers_path)) if answers_path is not None else None
        if resume and not (root / RECORD_NAME).is_symlink() and not (root / RECORD_NAME).exists():
            raise WizardError(f"There is no earlier setup record in {root}, so there is nothing to resume. "
                              "Start with `forgecommand setup wizard`; it checks every step anyway.")
        record = read_record(root) if resume else None
        steps = ordered_steps(default_steps() if steps is None else steps)
        if answers is not None and answers.skip_agent_program and not container_mode(env):
            raise WizardError("The answers file skips the agent tool, but on this machine setup writes the controller's configuration with the agent tool's path, "
                              "so it cannot be skipped here and nothing was run. Install the agent tool, give agent_program in the answers file instead of skip_agent_program, and run again.")
        if answers is not None:
            known = {step.name for step in steps}
            unknown = (set(answers.confirmations) | set(answers.inputs)) - known
            if unknown:
                raise WizardError("The answers file mentions steps this wizard does not have: " + ", ".join(sorted(unknown)[:5]) + ".")
    except WizardError as exc:
        print(f"{clean(exc)}", file=err)
        return EXIT_NOT_COMPLETE
    if interactive is None:
        interactive = answers is None and bool(getattr(sys.stdin, "isatty", lambda: False)())
    runner = CommandRunner(env)
    if completion is None and real_steps:
        from .setup_wizard_steps import final_check
        completion = lambda: final_check(runner.capture)  # noqa: E731 - the real wizard's result is one fresh controller read, never a record or an exit code
    session = Session(steps=steps, look=resolve_look(plain, env, out), out=out, err=err, state_root=root, runner=runner,
                      answers=answers, interactive=interactive, resume=record, custom_state_root=state_root is not None, completion=completion)
    if real_steps:
        from .setup_endpoint import ModelServiceSeam
        session.model_service = ModelServiceSeam()
    if clock is not None:
        session.clock = clock
    from . import setup_existing        # FC-47g2: an earlier install is offered Repair, Upgrade, the three Remove choices, or Exit before any step runs
    try:
        try:
            decided = setup_existing.confirm_recent_finish(session)      # R20-RECENT-RUN-CONFIRM: asked before anything else, also in the container
            # FC-41.3a2b: in the container there is no service unit to repair, upgrade or remove (its Remove path runs systemctl), so the offer is never made
            if decided is None and not container_mode(env):
                decided = setup_existing.offer(session, resume_requested=resume, delete_data=delete_data)
        except WizardError as exc:
            print(f"{clean(exc)}", file=err)
            return EXIT_NOT_COMPLETE
        finally:
            session.reset_screen()
        return run_wizard(session) if decided is None else decided
    finally:
        if interactive and answers is None:
            # R20-RESUME-CAUSE: keys pressed after the last question (an Up arrow from a mouse wheel over the full screen, then Enter) would become
            # commands at the shell the wizard returns to, and could start the wizard again at once.  No question is left to answer, so they are dropped.
            discard_typed_ahead()
