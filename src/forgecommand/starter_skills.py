"""The starter skills the product ships (FC-45, D-1 and D-2): three instruction-only packages and the catalog that pins them.

Each package is a folder under ``starter_skills/<id>/`` next to this module: a ``SKILL.md`` (Markdown only, with a name and a description) and fixtures under ``fixtures/``.  None declares a program or
a tool.  The catalog pins each package by its manifest digest (the one ``skill_store.manifest_digest`` computes), so a change to a shipped file without a deliberate change to the pin is refused here and
caught by a test.  ``load`` is the only reader: it reads the installed folder with the bounded no-follow reader, checks it like any package and compares its digest with the pin.

* **A starter skill is off until a person turns it on.**  Nothing here stores, registers or assigns anything.
* **Earlier releases stay known.**  ``EARLIER`` keeps every ``(ref, digest)`` pair a past release shipped, so an entry made from an older release is still recognised.  Never remove an entry.
* **Unknown or changed content fails closed.**  An unknown id, or files whose digest is not the pin, are refused in plain words and nothing is stored.

No model, provider or product name appears here.
"""
from __future__ import annotations

from pathlib import Path

from . import skill_store as store

VERSION = "1"
REF_PATTERN = store.SHIPPED_REF          # (one pattern, kept by the skill store, which judges the ``shipped`` provenance kind)

# (id, name, version, manifest digest).  Change a digest only together with the content it pins.
CURRENT: tuple[tuple[str, str, str, str], ...] = (
    ("careful-change", "Careful change", VERSION, "842fc19696c24a9b058234802a77ea6ad098ddcd64bf9ba29f963e68d3a4c65e"),
    ("write-tests", "Write tests", VERSION, "6010621efe94b183c15c27a9afcec611eec4952cd0a53027d7ab274e71831d1a"),
    ("review-a-change", "Review a change", VERSION, "cf25073fbe83ba003c1f2f28240b97a42f781b6ed2bccad5b37f70b3cfdc1a2d"),
)

# (ref, digest) pairs of starter packages earlier releases shipped.  Never remove an entry: an entry made from an older release must stay recognised.
EARLIER: list[tuple[str, str]] = []


def ref(skill_id: str, version: str) -> str:
    """The provenance reference of a starter package: ``starter:<id>@<version>``."""
    return f"starter:{skill_id}@{version}"


def known_pair(skill_ref: str, digest: str) -> bool:
    """Whether this ``(ref, digest)`` is a pair this release ships or an earlier release shipped."""
    return any(ref(item[0], item[2]) == skill_ref and item[3] == digest for item in CURRENT) or (skill_ref, digest) in EARLIER


def _row(skill_id: str) -> tuple[str, str, str, str]:
    for item in CURRENT:
        if item[0] == skill_id:
            return item
    raise store.SkillStoreRefused("That is not a starter skill this release ships. Choose one the starter list names. Nothing was stored.")


def pinned(skill_id: str) -> tuple[str, str, str, str]:
    """``(id, name, version, manifest digest)`` this release pins for a starter, or a plain refusal for an id the catalog does not ship."""
    return _row(skill_id)


def directory(skill_id: str) -> Path:
    """The installed folder of a starter package."""
    return Path(__file__).parent / "starter_skills" / skill_id


def load(skill_id: str, *, root: Path | None = None) -> dict[str, bytes]:
    """The checked files of a starter package, read from the installed folder (``root`` replaces the folder, for tests).  Refused, in plain words, for an unknown id or for files whose digest is not the pin."""
    pinned = _row(skill_id)
    read = store.files_from_directory(root if root is not None else directory(skill_id))
    # Installing the wheel byte-compiles the seed ``.py`` fixtures; the compiler's ``__pycache__/*.pyc`` output is not part of the package and is not text, so it is dropped (by name) before checking.
    # Only this reader does so: the reader for user-added packages stays strict.
    files = store.checked_files({name: data for name, data in read.items() if "__pycache__" not in name.split("/") and not name.endswith(".pyc")})
    if store.manifest_digest(files) != pinned[3]:
        raise store.SkillStoreRefused(f"The installed files of the starter skill {skill_id} are not the ones this release was built with, so they were not used. "
                                      "A changed file could give an agent different instructions than the ones that were checked. Reinstall ForgeCommand, or ask whoever runs it to. Nothing was stored.")
    return files
