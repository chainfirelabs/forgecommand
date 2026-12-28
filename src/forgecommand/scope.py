"""One path-segment-aware scope matcher for every read-scope and write-scope decision.

Scopes are repository-relative POSIX glob patterns, matched one path segment at a
time so a pattern can never reach further than it reads:

* ``*`` matches any run of characters inside one segment and never ``/``;
* ``?`` matches exactly one character that is not ``/``;
* ``[abc]`` / ``[!abc]`` match one character of a segment (never ``/``);
* a segment that is exactly ``**`` matches zero or more whole segments, except
  that a final ``**`` must match at least one (``src/**`` is everything under
  ``src/``, not the file ``src``); ``**`` anywhere inside a longer segment is
  an ordinary ``*``.

A path or pattern that is empty, absolute, contains a backslash or NUL, or has
an empty, ``.``, or ``..`` segment is never valid.  An invalid path matches no
pattern and an invalid pattern matches no path, so a refused shape fails closed
everywhere without each caller having to remember to check.

The previous implementation used ``fnmatch``, whose ``*`` also matched ``/``.
``src/*`` therefore used to allow ``src/a/b/c.py``.  ``legacy_scope_widening``
and ``scope_narrowing_warnings`` exist so an operator can see which existing
scopes mean less than they did.
"""
from __future__ import annotations

import fnmatch
import posixpath
import re
from functools import lru_cache
from typing import Iterable, Sequence

from .errors import ConfigurationError

_META = re.compile(r"[*?\[]")
MAX_SCOPE_LENGTH = 1024


def _unsafe_text(value: object) -> bool:
    return (not isinstance(value, str) or not value or len(value) > MAX_SCOPE_LENGTH
            or "\\" in value or "\x00" in value or value.startswith("/"))


def _segments(value: str) -> tuple[str, ...] | None:
    """Split a path or pattern; None when it is not a safe repository-relative shape."""
    if _unsafe_text(value):
        return None
    parts = tuple(value.split("/"))
    if any(part in {"", ".", ".."} for part in parts):
        return None
    return parts


def is_safe_path(path: object) -> bool:
    return isinstance(path, str) and _segments(path) is not None


def is_canonical_repo_path(path: object) -> bool:
    """True only for a repository-relative POSIX path that already is its own canonical form (PX-1i r3, I10r3): equal to its ``posixpath.normpath``, not absolute, with no ``.``, ``..``
    or empty component, no backslash and no NUL.  A path that merely *means* a safe one (``./a``, ``a//b``, ``a/../b``) is not eligible, so two spellings of one file never both pass."""
    return isinstance(path, str) and _segments(path) is not None and posixpath.normpath(path) == path


def validate_scope_pattern(pattern: object) -> str:
    """Return a safe pattern or raise a plain-language error naming the problem."""
    if not isinstance(pattern, str) or not pattern:
        raise ConfigurationError("a scope pattern must be non-empty text")
    if "\\" in pattern:
        raise ConfigurationError(f"scope pattern {pattern!r} contains a backslash; use '/' separators")
    if pattern.startswith("/"):
        raise ConfigurationError(f"scope pattern {pattern!r} is absolute; scopes are relative to the repository root")
    if _segments(pattern) is None:
        raise ConfigurationError(f"scope pattern {pattern!r} is not a clean repository-relative path (no empty, '.', '..', or NUL segments)")
    return pattern


def validate_scope_patterns(patterns: Iterable[object]) -> tuple[str, ...]:
    return tuple(validate_scope_pattern(item) for item in patterns)


def _segment_regex(segment: str) -> str:
    out: list[str] = []
    index = 0
    while index < len(segment):
        char = segment[index]
        index += 1
        if char == "*":
            while index < len(segment) and segment[index] == "*":
                index += 1
            out.append("[^/]*")
        elif char == "?":
            out.append("[^/]")
        elif char == "[":
            close = index
            if close < len(segment) and segment[close] in "!^":
                close += 1
            if close < len(segment) and segment[close] == "]":
                close += 1
            while close < len(segment) and segment[close] != "]":
                close += 1
            if close >= len(segment):
                out.append(re.escape("["))
                continue
            body = segment[index:close]
            index = close + 1
            negate = body[:1] in {"!", "^"}
            if negate:
                body = body[1:]
            body = re.sub(r"([\[&~|])", r"\\\1", body)
            # A range such as '[ -~]' or '[.-0]' includes '/' (0x2F); the look-ahead keeps every class inside its segment.
            out.append(f"[^{body}/]" if negate else f"(?:(?!/)[{body}])")
        else:
            out.append(re.escape(char))
    return "".join(out)


@lru_cache(maxsize=2048)
def _compile(pattern: str) -> "re.Pattern[str] | None":
    parts = _segments(pattern)
    if parts is None:
        return None
    regex = ""
    last = len(parts) - 1
    for position, part in enumerate(parts):
        if part == "**":
            regex += "[^/]+(?:/[^/]+)*" if position == last else "(?:[^/]+/)*"
            continue
        regex += _segment_regex(part) + ("" if position == last else "/")
    try:
        return re.compile(regex)
    except re.error:
        return None


def scope_matches(path: str, pattern: str) -> bool:
    """True when the safe repository-relative ``path`` is inside the safe ``pattern``."""
    if not isinstance(path, str) or not isinstance(pattern, str) or _segments(path) is None:
        return False
    compiled = _compile(pattern)
    return compiled is not None and compiled.fullmatch(path) is not None


def scope_matches_any(path: str, patterns: Iterable[str]) -> bool:
    return any(scope_matches(path, pattern) for pattern in patterns)


# ------------------------------------------------------------------ overlap
def _literal(segment: str) -> bool:
    return _META.search(segment) is None


def scopes_overlap(left: str, right: str) -> bool:
    """Conservative: True unless the two patterns are provably disjoint.

    Provably disjoint means one of: both literal and different; one literal path the other does not match;
    neither contains ``**`` and they differ in depth, or a position holds two different literal segments, or a
    literal segment cannot satisfy the other's glob segment; or, when ``**`` is present, their literal
    leading segments disagree.  Anything else (for example ``src/*/x.py`` against ``src/a/*``) overlaps.
    An unsafe pattern is treated as overlapping everything so it can never be used to hide a conflict.
    """
    a, b = _segments(left), _segments(right)
    if a is None or b is None:
        return True
    if left == right:
        return True
    a_literal, b_literal = all(_literal(part) for part in a), all(_literal(part) for part in b)
    if a_literal and b_literal:
        return False
    if a_literal:
        return scope_matches(left, right)
    if b_literal:
        return scope_matches(right, left)
    if "**" not in a and "**" not in b:
        if len(a) != len(b):
            return False
        for x, y in zip(a, b):
            if _literal(x) and _literal(y):
                if x != y:
                    return False
            elif _literal(x) and not fnmatch.fnmatchcase(x, y):
                return False
            elif _literal(y) and not fnmatch.fnmatchcase(y, x):
                return False
        return True
    for x, y in zip(a, b):
        if not (_literal(x) and _literal(y)):
            break
        if x != y:
            return False
    return True


def _segment_within(candidate: str, allowed: str) -> bool:
    """One non-``**`` candidate segment is covered by one non-``**`` allowed segment."""
    if candidate == allowed or allowed == "*":
        return True
    if _literal(allowed):
        return False
    if _literal(candidate):
        return re.fullmatch(_segment_regex(allowed), candidate) is not None
    return False


@lru_cache(maxsize=4096)
def _segments_within(candidate: tuple[str, ...], allowed: tuple[str, ...]) -> bool:
    if not allowed:
        return not candidate
    if allowed[0] == "**":
        if len(allowed) == 1:
            return bool(candidate)
        return any(_segments_within(candidate[index:], allowed[1:]) for index in range(len(candidate) + 1))
    if not candidate or candidate[0] == "**":
        return False
    return _segment_within(candidate[0], allowed[0]) and _segments_within(candidate[1:], allowed[1:])


def scope_within(candidate: str, allowed: str) -> bool:
    """Conservative containment: True only when every path ``candidate`` can match, ``allowed`` matches too.

    Decided segment by segment with the matcher's own rules: a literal allowed segment needs the identical
    literal candidate segment (``src`` never covers ``src*`` or ``src-other``); ``*`` covers exactly one
    segment; only an allowed ``**`` covers a run of segments, including a candidate ``**``.  Glob segments
    other than ``*`` cover a candidate glob only when the two are identical.  An unsafe candidate or allowed
    pattern (absolute, ``..``, empty segment, backslash) is never within anything.  False may be a
    refusal of a scope that is in fact contained; it is never the reverse.
    """
    a, b = _segments(candidate) if isinstance(candidate, str) else None, _segments(allowed) if isinstance(allowed, str) else None
    if a is None or b is None:
        return False
    return _segments_within(a, b)


def literal_root(pattern: str) -> str | None:
    """The first segment when it is literal (the coarse grouping the scheduler uses), else None."""
    parts = _segments(pattern)
    if parts is None or not _literal(parts[0]):
        return None
    return parts[0]


# ------------------------------------------------------------- migration aid
def legacy_scope_matches(path: str, pattern: str) -> bool:
    """The pre-FR-30 meaning (``fnmatch`` semantics where ``*`` crosses ``/``), for warnings only; never for authority."""
    return fnmatch.fnmatch(path, pattern)


def legacy_scope_widening(pattern: str, paths: Sequence[str]) -> list[str]:
    """Paths that the old semantics allowed under ``pattern`` and the segment-aware semantics now refuse."""
    return [path for path in paths if legacy_scope_matches(path, pattern) and not scope_matches(path, pattern)]


def _uses_crossing_star(pattern: str) -> bool:
    return any("*" in part and part != "**" for part in pattern.split("/"))


def scope_narrowing_warnings(patterns: Iterable[str], tracked_paths: Sequence[str] | None = None, *, limit: int = 5) -> list[dict[str, object]]:
    """Plain-language warnings for scope patterns that mean less than they used to.

    With ``tracked_paths`` the warning is exact (it lists files the pattern no longer reaches).  Without them it is
    advisory: any single-segment ``*`` could have crossed directories under the old rules.
    """
    warnings: list[dict[str, object]] = []
    for pattern in patterns:
        if not isinstance(pattern, str):
            continue
        if _segments(pattern) is None:
            warnings.append({"scope": pattern, "kind": "REFUSED_SHAPE",
                             "message": f"scope {pattern!r} is absolute, contains '..' or a backslash, or is otherwise not a clean repository-relative path, so it now matches nothing. Replace it with a relative pattern."})
            continue
        if tracked_paths is not None:
            lost = legacy_scope_widening(pattern, tracked_paths)
            if lost:
                sample = ", ".join(lost[:limit]) + (f" and {len(lost) - limit} more" if len(lost) > limit else "")
                warnings.append({"scope": pattern, "kind": "NARROWED", "paths_no_longer_matched": len(lost),
                                 "message": f"scope {pattern!r} no longer reaches {len(lost)} existing file(s) it used to allow ({sample}). '*' now stops at '/'; use '**' (for example 'dir/**') to include subdirectories."})
        elif _uses_crossing_star(pattern):
            warnings.append({"scope": pattern, "kind": "MAY_BE_NARROWED",
                             "message": f"scope {pattern!r} uses '*', which used to match across '/' and now stops at it. If it was meant to cover subdirectories, use '**' (for example 'dir/**')."})
    return warnings
