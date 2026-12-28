"""Readable file names (FC-NOFILE / R4-11, contract N1-N6).

Two kinds of name, one helper:

* Person-facing names ``<word>_YYYY-MM-DD_HH-MM-SS[.<ext>]`` (local time, to the second).  ``create_person_path`` creates one exclusively and adds
  ``_2``, ``_3`` ... when the name is taken (up to ``_99``, then it refuses in a plain sentence).  Nothing is ever overwritten.
* Internal records looked up by digest: ``<kind>_<subject>_YYYY-MM-DD_HH-MM-SS_<digest12>[.json]``.  The full digest is a field inside the record and the
  name is never trusted: ``find_record`` accepts only a candidate whose digest *inside* equals the wanted digest, and still finds the earlier plain
  ``<digest>[.json]`` names.  Two matches fail closed.

Every record also stores the moment with its UTC offset (``moment_text``) so a clock change or the repeated autumn hour never confuses ordering.
``current_moment`` is the clock seam: tests replace it.
"""
from __future__ import annotations

import os
import re
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from .errors import ConfigurationError

SLUG_LIMIT = 40
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_STAMP = "%Y-%m-%d_%H-%M-%S"
_SLUG = re.compile(r"[^a-z0-9-]+")


class FileNameError(ConfigurationError):
    """A name could not be made or a record could not be found without doubt."""


def current_moment() -> datetime:
    """Now, local wall-clock time with its UTC offset.  The seam tests replace."""
    return datetime.now().astimezone()


def moment_text(now: datetime) -> str:
    """ISO 8601 with the UTC offset, to the second, for the inside of a record."""
    return now.replace(microsecond=0).isoformat()


def parse_moment(text: str) -> datetime:
    try:
        value = datetime.fromisoformat(text)
    except (TypeError, ValueError) as exc:
        raise FileNameError("a recorded moment is not an ISO 8601 time with a UTC offset") from exc
    if value.tzinfo is None:
        raise FileNameError("a recorded moment has no UTC offset")
    return value


def slug(word: str) -> str:
    """``[a-z0-9-]``, at most 40 characters, never empty."""
    cleaned = _SLUG.sub("-", str(word).lower()).strip("-")[:SLUG_LIMIT].strip("-")
    return cleaned or "item"


def person_name(word: str, now: datetime, ext: str = "") -> str:
    """``<word>_YYYY-MM-DD_HH-MM-SS[.<ext>]`` (local time as given)."""
    suffix = "." + ext.lstrip(".") if ext else ""
    return f"{slug(word)}_{now.strftime(_STAMP)}{suffix}"


def create_person_path(directory: Path | str, word: str, now: datetime | None = None, ext: str = "", *, folder: bool = False) -> Path:
    """Create, exclusively, an empty file (or folder) named by ``person_name`` in ``directory``; on a clash add ``_2`` ... ``_99``.  Returns its path."""
    moment = now or current_moment()
    stem = person_name(word, moment, "")
    suffix = "." + ext.lstrip(".") if ext else ""
    base = Path(directory)
    for number in range(1, 100):
        path = base / (stem + ("" if number == 1 else f"_{number}") + suffix)
        try:
            if folder:
                os.mkdir(path, 0o700)
            else:
                os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600))
        except FileExistsError:
            continue
        return path
    raise FileNameError(f"There are already 99 items named {stem}{suffix} in {base}, so no new one was made. "
                        "Nothing was overwritten. Wait a moment and try again, or tidy that folder.")


def free_person_path(directory: Path | str, word: str, now: datetime | None = None, ext: str = "") -> Path:
    """The first ``person_name`` in ``directory`` that does not exist yet (``_2`` ... ``_99`` on a clash), without creating it: the name a rename will move
    something to.  The caller renames without replacing and still refuses an existing target; the same refusal sentence as ``create_person_path`` after 99."""
    moment = now or current_moment()
    stem = person_name(word, moment, "")
    suffix = "." + ext.lstrip(".") if ext else ""
    base = Path(directory)
    for number in range(1, 100):
        path = base / (stem + ("" if number == 1 else f"_{number}") + suffix)
        if not os.path.lexists(path):
            return path
    raise FileNameError(f"There are already 99 items named {stem}{suffix} in {base}, so nothing was moved there. "
                        "Nothing was overwritten. Wait a moment and try again, or tidy that folder.")


def set_aside_word(name: str) -> str:
    """``<slug(name)>-removed``: the word of a set-aside folder (the new form ``<slug(name)>-removed_YYYY-MM-DD_HH-MM-SS``)."""
    return f"{slug(name)}-removed"


_SET_ASIDE_OLD = re.compile(r"^.+\.removed-\d{4}-\d{2}-\d{2}-\d{4}$")
_SET_ASIDE_NEW = re.compile(r"^[a-z0-9-]+-removed_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(_\d{1,2})?$")


def is_set_aside_name(name: str) -> bool:
    """True for the older ``<name>.removed-YYYY-MM-DD-HHMM`` and the new ``<word>-removed_YYYY-MM-DD_HH-MM-SS[_n]`` set-aside folder names."""
    return bool(_SET_ASIDE_OLD.fullmatch(name) or _SET_ASIDE_NEW.fullmatch(name))


def record_name(kind: str, subject: str, digest: str, now: datetime, ext: str = ".json") -> str:
    """``<kind>_<subject>_YYYY-MM-DD_HH-MM-SS_<digest12>[.json]``."""
    if not re.fullmatch(r"[0-9a-f]{64}", str(digest)):
        raise FileNameError("a record name needs the full 64-character digest")
    return f"{slug(kind)}_{slug(subject)}_{now.strftime(_STAMP)}_{digest[:12]}{ext}"


def record_candidates(names: list[str], digest: str, suffix: str = ".json") -> list[str]:
    """The names that could hold the record with ``digest``: ``*_<digest12><suffix>`` and the older plain ``<digest><suffix>``."""
    tail = "_" + digest[:12] + suffix
    return sorted(name for name in names if name == digest + suffix or (name.endswith(tail) and len(name) > len(tail)))


def find_record(directory_fd: int, digest: str, read_digest: Callable[[str], tuple[str, Any] | None], *, suffix: str = ".json") -> tuple[str, Any] | None:
    """The one record in ``directory_fd`` whose digest *inside* is ``digest``, as ``(name, value)``, or None when there is none.

    ``read_digest(name)`` opens that entry with the caller's own safety (a regular file or a plain folder, no link, descriptor relative) and returns
    ``(inside_digest, value)``; it returns None when the entry is gone and raises when the entry is unsafe, which fails closed.  A candidate whose inside
    digest differs is ignored (the name is never trusted).  Two accepted candidates raise ``FileNameError`` naming both."""
    if not re.fullmatch(r"[0-9a-f]{64}", str(digest)):
        return None
    found: list[tuple[str, Any]] = []
    for name in record_candidates(os.listdir(directory_fd), digest, suffix):
        read = read_digest(name)
        if read is not None and read[0] == digest:
            found.append((name, read[1]))
    if len(found) > 1:
        raise FileNameError("More than one saved record claims the same digest (" + ", ".join(name for name, _ in found) + "), so none was used. "
                            "Nothing was changed. Keep the one you recognize, set the other aside, and try again.")
    return found[0] if found else None
