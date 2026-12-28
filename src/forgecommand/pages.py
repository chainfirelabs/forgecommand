"""The pages that carry the sidebar and the safety bar, put together once (FC-37.3, D-110).

Nine pages (account, admin, agent-map, dashboard, docs, environments, review, skills, status) carry the same sidebar and safety bar.  That markup lives once, in ``templates/chrome.html``.  Each of the
nine page files holds one marker where it goes, naming the page's own link in the sidebar and how that link is marked as current::

    <!-- chrome current="tab-status" value="page" -->

``page(name)`` returns the page with the marker replaced by the fragment, and with ``aria-current="<value>"`` put on the named link, straight after its ``href``.  The result is the same text the
page files held before the markup was shared, byte for byte.  A page that carries no chrome (the sign-in page, the "projects need a sign-in" page) goes through unchanged.

This happens once, when the service module is imported, from packaged files only.  No request or user data enters it, and it is not a template engine: one marker, one fragment, one attribute.
Anything wrong (no marker, a second one, an unknown link, a bad value, a marker left in the result) raises ``ValueError`` naming the page, so a broken page stops the service from starting
rather than reaching a browser.  Nothing serves the fragment itself.
"""
from __future__ import annotations

import re
from importlib.resources import files

CHROME_PAGES = ("account", "admin", "agent-map", "dashboard", "docs", "environments", "review", "skills", "status")      # the pages that must carry the marker
CURRENT_VALUES = frozenset({"page", "true"})      # "page" on the page's own link; "true" on Work for the review page (a page inside Work)
_MARKER_START = "<!-- chrome"
_MARKER = re.compile(r'<!-- chrome current="([a-z][a-z0-9-]{0,63})" value="([a-z]{1,16})" -->')
_LINK = re.compile(r'<a id="([a-z][a-z0-9-]*)" href="[^"]*"')


def _read(*parts: str) -> str:
    return files("forgecommand").joinpath("templates", *parts).read_bytes().decode("utf-8")


def fragment() -> str:
    """The shared markup: ``templates/chrome.html`` without the one newline that ends the file."""
    text = _read("chrome.html")
    return text[:-1] if text.endswith("\n") else text


def compose(name: str, text: str, chrome: str) -> str:
    """Put ``chrome`` into ``text`` (the page called ``name``) at its marker.  Pure; raises ``ValueError`` naming the page for anything wrong."""
    count = text.count(_MARKER_START)
    if count == 0:
        if name in CHROME_PAGES:
            raise ValueError(f"page {name!r} has no chrome marker; it must carry one marker where the sidebar and safety bar go")
        return text      # a page that carries no chrome goes through unchanged
    if count > 1:
        raise ValueError(f"page {name!r} has {count} chrome markers; it must carry exactly one")
    found = _MARKER.search(text)
    if found is None:
        raise ValueError(f"page {name!r} has a chrome marker that is not of the form <!-- chrome current=\"tab-id\" value=\"page\" -->")
    link, value = found.group(1), found.group(2)
    if value not in CURRENT_VALUES:
        raise ValueError(f"page {name!r} marks its link with value {value!r}; it must be one of {sorted(CURRENT_VALUES)}")
    if " aria-current" in chrome:
        raise ValueError(f"page {name!r} cannot be composed: the shared chrome already carries an aria-current attribute")
    links = [match for match in _LINK.finditer(chrome) if match.group(1) == link]
    if len(links) != 1:
        raise ValueError(f"page {name!r} names the link {link!r}, which the shared chrome has {len(links)} times; it must have exactly one")
    at = links[0].end()
    marked = f'{chrome[:at]} aria-current="{value}"{chrome[at:]}'
    composed = f"{text[:found.start()]}{marked}{text[found.end():]}"
    if _MARKER_START in composed:
        raise ValueError(f"page {name!r} still holds a chrome marker after composing")
    return composed


def page(name: str) -> str:
    """The page called ``name`` as it is served."""
    return compose(name, _read(f"{name}.html"), fragment())
