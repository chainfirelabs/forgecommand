"""The one matcher for Git configuration names that name a program to run or a file to read elsewhere.

Registration (``checkout_layout``) judges a clone's ``.git/config`` with it before any Git runs, and ``gitops`` judges the live configuration with it before every Git step that
could run a driver, so a setting added after registration is refused exactly as it would have been at registration.  It imports nothing from the package (``gitops`` is imported
early and must not pull in the rest).
"""
from __future__ import annotations

from collections.abc import Iterable

# A whole section is refused: ``include`` pulls in other files; ``filter``, ``credential``, ``uploadpack`` and ``receive`` name programs to run.
REFUSED_SECTIONS = frozenset({"include", "includeif", "filter", "credential", "uploadpack", "receive", "hook"})
# Exact keys (``a.b.c`` with any subsection shown as ``*``), compared after lower-casing.
REFUSED_KEYS = frozenset({
    "merge.*.driver", "diff.*.textconv", "diff.*.command", "diff.external", "core.sshcommand", "core.gitproxy", "core.fsmonitor", "core.hookspath", "core.askpass",
    "core.editor", "core.pager", "sequence.editor", "remote.*.uploadpack", "remote.*.receivepack", "gpg.program", "gpg.*.program", "core.alternaterefscommand",
    # Not programs, but they make Git read settings or work files elsewhere: a second config file (config.worktree) or another work tree.
    "core.worktree", "extensions.worktreeconfig", "core.attributesfile",
})
# Fail closed on any other key that names a program by its last part.
REFUSED_LAST_PARTS = frozenset({"command", "cmd", "program", "driver", "textconv", "editor", "pager", "sshcommand", "askpass", "hookspath", "fsmonitor"})



def refused_key(key: str) -> str | None:
    """Why this lower-cased key (``section[.subsection].name``) is refused, or ``None``."""
    parts = key.split(".")
    section, name = parts[0], parts[-1]
    if section in REFUSED_SECTIONS:
        return f"it has a [{section}] section"
    generic = ".".join([parts[0], "*", parts[-1]]) if len(parts) > 2 else key
    if key in ("core.worktree", "extensions.worktreeconfig", "core.attributesfile"):
        return f"it sets {key}, which makes Git read files outside this checkout"
    if key in REFUSED_KEYS or generic in REFUSED_KEYS:
        return f"it sets {key}, which names a program to run"
    if name in REFUSED_LAST_PARTS:
        return f"it sets {key}, which looks like a program to run"
    return None


def refused_config_names(names: Iterable[str]) -> list[str]:
    """The key names (``section[.subsection].name``, any case) that registration and every later controller Git step refuse, sorted and de-duplicated.

    This is the one matcher: ``check_checkout`` judges a clone's configuration with it before registration, and ``gitops`` judges the live configuration with it before Git
    checks out, merges or diffs, so a setting added after registration is refused the same way."""
    return sorted({name for name in (str(item).strip().casefold() for item in names) if name and refused_key(name) is not None})
