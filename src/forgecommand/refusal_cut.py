"""The one cut for a refusal's message (issues row 151).  The command line and the stored intent body both use it, so a reader sees the same cut in either."""
from __future__ import annotations

import re

REFUSAL_LIMIT = 1000      # a refusal's message is cut at this length
_CUT = " ..."             # ends a message that was cut, so the reader can see words are missing


def _cut_at_word(text: str, room: int) -> str:
    """``text`` when it fits in ``room``, else its longest run of whole words that fits with ``_CUT`` after it.  When the part before the cut has
    no space in it (a long path or token), its first characters are kept instead, with ``_CUT`` after them.  The result is never longer than ``room``."""
    if len(text) <= room:
        return text
    cut = text[:max(room - len(_CUT) + 1, 0)]       # one character more than the words may take, to see whether the cut lands between words
    end = len(cut) - 1
    while end >= 0 and not cut[end].isspace():
        end -= 1
    head = cut[:end].rstrip() if end >= 0 else ""
    if not head:
        head = text[:max(room - len(_CUT), 0)].rstrip()
    return head + _CUT if head else _CUT.strip()[:max(room, 0)]


def cut_refusal(text: str) -> str:
    """A refusal's message cut to ``REFUSAL_LIMIT``.  A message that fits is unchanged.  A longer one keeps its last ``Next: ...`` part whole and
    gives up the words before it, cut between words and ending with ``_CUT``; a Next part too long by itself is cut the same way.  Nothing is added
    but the marker."""
    if len(text) <= REFUSAL_LIMIT:
        return text
    found = [match.start() for match in re.finditer(r"(?:^|(?<=\s))Next: ", text)]
    if not found:
        return _cut_at_word(text, REFUSAL_LIMIT)
    front, nxt = text[:found[-1]].rstrip(), text[found[-1]:]
    if len(nxt) + len(_CUT) > REFUSAL_LIMIT:
        return _cut_at_word(nxt, REFUSAL_LIMIT)
    return _cut_at_word(front, REFUSAL_LIMIT - len(nxt) - 1) + " " + nxt
