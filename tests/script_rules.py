"""Shared by the page-safety tests (no tests of its own).

The pages keep an access token in the tab (sessionStorage) and never use browser storage for anything else.  Stage 17a.4 adds one narrow exception: a person who chooses
"Remember this device" has a password-sign-in credential kept in this browser (localStorage, one key, ``forgecommand.token``), so every page must be able to *read* it, and
end it again.  Only the sign-in page writes it.  ``page_script`` removes exactly those lookups before the old rule ("no localStorage") is applied, so any other use still fails.
"""
from __future__ import annotations

import re

_READS = re.compile(r"window\.localStorage\.(?:getItem|removeItem)\('forgecommand\.token'\)")
_WRITES = re.compile(r"window\.localStorage\.setItem\('forgecommand\.token',[A-Za-z.\[\]]+\)")


# ECO-D-617: the unsent request is kept in this browser by design (issue 195).  Exactly one more key is allowed: the draft (text only, per account, cleared at
# sign-out and when the session ends or is refused).  Only the DRAFT_KEY constant and the sidebar's literal key are removed here; any other use still fails.
_DRAFT = re.compile(r"window\.localStorage\.(?:getItem|setItem|removeItem)\(DRAFT_KEY\b|window\.localStorage\.removeItem\('forgecommand\.new-project-draft'\)")


def page_script(script: str, *, writes: bool = False) -> str:
    """``script`` without the remembered-sign-in lookups and the draft's lookups (and, for the sign-in page only, its one write), for the "no other browser storage" rules."""
    cleaned = _DRAFT.sub("", _READS.sub("", script))
    return _WRITES.sub("", cleaned) if writes else cleaned


# RC-BASE-FIX follow-up (FC-POST-DESTINATIONS): the pages' fetch and POST rules pin WHERE a script sends, not how many times.  Every ``fetch(`` call site is
# listed by its first argument (a literal path, or ``var:<name>`` for a variable such as apiGet's ``path``, or ``<expression>`` for anything else), and every
# POST method (any quoting or spacing) is mapped to the literal path(s) its enclosing top-level function sends to, through ``fetch`` or the shell's
# ``door.net.request``.  A POST whose function names no literal path maps to ``<unknown>``, so a POST to a new place fails an exact-set assertion.
_FETCH = re.compile(r"\bfetch\(\s*(?:'([^']*)'|\"([^\"]*)\"|([A-Za-z_$][\w$]*)\s*[,)])?")
_POST = re.compile(r"""\bmethod\s*:\s*['"`]POST['"`]""", re.IGNORECASE)
_FUNCTION = re.compile(r"^(?:async\s+)?function\s", re.MULTILINE)
_SENT_TO = re.compile(r"""\bfetch\(\s*['"]([^'"]*)['"]|\.net\.request\(\s*'[^']*'\s*,\s*['"]([^'"]*)['"]""")


def fetch_targets(script: str) -> list[str]:
    """Every ``fetch(`` call site's first argument, sorted (repeats kept)."""
    targets = []
    for match in _FETCH.finditer(script):
        literal = match.group(1) if match.group(1) is not None else match.group(2)
        targets.append(literal if literal is not None else f"var:{match.group(3)}" if match.group(3) else "<expression>")
    return sorted(targets)


def post_destinations(script: str) -> set[str]:
    """The set of paths the script POSTs to, each POST mapped through its enclosing top-level function."""
    starts = [match.start() for match in _FUNCTION.finditer(script)]
    destinations: set[str] = set()
    for post in _POST.finditer(script):
        begin = max((start for start in starts if start <= post.start()), default=0)
        end = min((start for start in starts if start > post.start()), default=len(script))
        paths = {a or b for a, b in _SENT_TO.findall(script[begin:end])}
        destinations |= paths or {"<unknown>"}
    return destinations
