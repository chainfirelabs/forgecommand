"""Test helper (FC-37.3, D-110): read a template file the way the service serves it.

Eight pages keep their sidebar and safety bar in ``templates/chrome.html`` and carry a marker where it goes (``forgecommand.pages``).  A test that looks at one of those pages must look at
the page as it is served, not at the raw file with the marker in it.  ``page_text("status.html")`` and ``page_bytes("status.html")`` do that; for any other template file (a script, a
stylesheet, the sign-in page) they read the file as it is.  The composition itself is ``forgecommand.pages``, the code under test; this module only picks between "composed" and "raw".
"""
from __future__ import annotations

from pathlib import Path

from forgecommand import pages

TEMPLATES = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates"


def _composed_name(filename: str) -> str | None:
    stem, dot, suffix = filename.rpartition(".")
    return stem if dot and suffix == "html" and stem in pages.CHROME_PAGES else None


def page_text(filename: str) -> str:
    name = _composed_name(filename)
    return pages.page(name) if name else (TEMPLATES / filename).read_text(encoding="utf-8")


def page_bytes(filename: str) -> bytes:
    return page_text(filename).encode("utf-8")


def source_text(relative: str) -> str:
    """A file of the package given as ``templates/x.html``, ``agent_map.py`` and so on, composed when it is one of the eight pages."""
    if relative.startswith("templates/"):
        return page_text(relative[len("templates/"):])
    return (TEMPLATES.parent / relative).read_text(encoding="utf-8")
