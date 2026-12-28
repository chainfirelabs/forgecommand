"""Typed-ahead input guard (FC-49r4b): a key pressed while setup was still working must never answer the next question.

Standard library only.  ``discard_typed_ahead`` drops whatever the terminal has queued but not yet read; ``terminal_ask`` does that before it asks;
``confirm`` is a yes/no that never guesses (an empty or unclear answer is asked again, and running out of tries is a no).
"""
from __future__ import annotations

import sys
from collections.abc import Callable
from typing import IO


def discard_typed_ahead(stream: IO[str] | None = None) -> bool:
    """Drop unread keystrokes queued on a terminal.  A stream that is not a terminal is left alone (True); any termios or OS error gives False."""
    stream = stream if stream is not None else sys.stdin
    try:
        if not stream.isatty():
            return True
        import termios
        termios.tcflush(stream.fileno(), termios.TCIFLUSH)
        return True
    except (ImportError, OSError, ValueError, AttributeError, termios_error()):
        return False


def termios_error() -> type[BaseException]:
    try:
        import termios
        return termios.error
    except ImportError:
        return OSError


def terminal_ask(question: str) -> str:
    """``input`` after discarding anything typed ahead; the question has terminal control sequences removed (it may name a model or a server)."""
    from .render import terminal_safe
    discard_typed_ahead()
    return input(terminal_safe(question))


def read_edited_line(prompt: str) -> str:
    """``input`` for the setup wizard's line editor (R21-WIZARD-INPUT).  The wizard has already discarded typed-ahead keys before drawing the
    question and cleaned the prompt of control bytes; only its colour sequences remain, marked so the editor counts no column for them."""
    return input(prompt)


def confirm(ask: Callable[[str], str], say: Callable[[str], None], question: str, *, tries: int = 3) -> bool:
    """True only for y/yes.  An empty or unclear answer is asked again (``tries`` answers in all); end of input or running out of tries is False."""
    for _ in range(max(1, tries)):
        try:
            reply = ask(question).strip().lower()
        except EOFError:
            return False
        if reply in ("y", "yes"):
            return True
        if reply in ("n", "no"):
            return False
        say("Please type y or n.")
    return False
