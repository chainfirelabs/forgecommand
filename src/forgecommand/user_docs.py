"""The user-document reader and lint (FC-40.1a): Markdown files in the repository become the typed blocks the Docs page draws, and anything outside a small subset is a finding.

A user document is shown to every reader, so nothing here ever produces HTML.  ``parse`` returns data only (text and typed runs); the page sets every string as text.  Standard library only, no
network.  Like the skill lint, each finding is one bounded plain sentence, and changing a rule changes ``LINT_VERSION`` so a cached verdict is stale.

The Markdown subset
-------------------
* ``# Title`` once, first.  The first paragraph after it, before any ``##``, is the summary.  ``## Section`` starts a section; its id comes from the heading text by GitHub's rule (lower-case,
  delete every character that is not a letter, digit, space, hyphen or underscore, spaces to hyphens; a repeat gets ``-1``, ``-2``, counted over all headings in order, the ``#`` title
  included).  An id is ``a-z0-9`` and ``-`` and at most 96 characters; any other heading is a finding.  The old ``{#id}`` ending is a finding.  Old ids live on as aliases
  (``docs/USER-DOC-ALIASES.json``, {path: {old id: new id}}).  ``### Subsection`` is a ``heading`` block inside a section.  Deeper headings, skipped levels, setext headings and rules are findings.
* Paragraphs (lines joined by one space), bullet lists (``- `` or ``* ``), numbered lists (``1. ``, which become ``steps``), ``> **Note:** text`` (a ``note``), fenced code
  (three backticks and an optional language word), tables (a ``|`` header row, a ``|---|`` row, then rows) and an image alone on its line, ``![description](images/name.png)``
  (the name is lowercase letters, digits and hyphens, with png, jpg, jpeg or webp; any other target is a finding, and the parser does not check that the file exists).
* A list item is one line of text.  Lines indented by exactly the item's content width (3 for ``1. ``, 4 for ``10. ``, 2 for ``- ``) belong to that item: a paragraph, a Note, or a code
  fence whose lines carry the indent.  Blank lines between them are fine.  A non-blank line at the left edge that is not a new item ends the list.  Nested lists are a finding.
* Inline: `` `code` ``, ``**bold**``, ``*italic*`` and ``[label](target)``.  An underscore is never emphasis.  A backslash before an ASCII punctuation mark gives that mark as text, so any text
  round-trips (the one-off converter, retired with docs-guides.json, escaped ``\\ * ` [ < &``, and the first character of a line that would start a block).  An unclosed mark is a finding.

Block shapes (the JSON guide shape, with additions)
---------------------------------------------------
A document is ``{id, title, summary, sections: [{id, title, blocks}]}``.  Blocks:
``{"type": "p"|"note", "text"}``, ``{"type": "list"|"steps", "items": [text]}``, ``{"type": "heading", "id", "text"}``, ``{"type": "code", "language", "text"}``,
``{"type": "table", "header": [text], "rows": [[text]]}``, ``{"type": "image", "src": "images/name.png", "alt"}``.  ``text`` is always the plain text with the marks removed.  Only when a
paragraph, note or item holds a mark is a ``runs`` key added (for ``list``/``steps``, one run list per item): ``runs`` is a list of ``{"t": "text"|"code"|"bold"|"italic", "text"}``,
``{"t": "doc", "text", "doc", "anchor"}`` (an in-page link to a document in the set, and a ``#anchor`` or ``""``) and ``{"t": "link", "text", "href", "external": true}`` (an ``http:`` or
``https:`` address; the plain ``text`` holds the label only).  A table adds ``header_runs`` and/or ``row_runs`` (the same run lists, one per cell, ``null`` for a plain cell) when a cell holds
a mark; ``header`` and ``rows`` stay plain.  A ``steps`` block adds ``"start": n`` when its first item is written with a number other than 1.  A ``list`` or ``steps`` block whose items
hold child blocks adds ``item_blocks``: one list of blocks (paragraph, note, code, image) per item, empty for an item with none; ``items`` stays the plain strings.  Headings are plain text.

Document ids: a file under ``docs/guides/`` has its file name as id (``sign-in``); any other file is ``ref-`` and its file name, so ``docs/LIMITATIONS.md`` cannot collide with a guide.

Raw HTML (a ``<`` that opens a tag, ``<!--``), character references (``&lt;``), images that are not alone on a line or not a file in the images folder, footnotes, other link schemes and secrets (``documents.scan``; its generic key-and-value hit is a finding unless the value is a placeholder: <angle brackets>, example, redacted, your-..., or only * or only . characters) are findings; the text is kept as text.
No model, provider or product name appears here.
"""
from __future__ import annotations

import json
import os
import posixpath
import re
from pathlib import Path
from typing import Any, Iterable, Mapping

from . import documents as documents_module
from .security import REDACTION_MARKER, redact_text

LINT_VERSION = 4
MAX_BYTES = 512 * 1024
MAX_FINDINGS = 1000
MAX_MESSAGE_CHARS = 300
RULE_ENCODING, RULE_SIZE, RULE_TITLE, RULE_SUMMARY, RULE_HEADING, RULE_STRUCTURE = "encoding", "size", "title", "summary", "heading", "structure"
RULE_HTML, RULE_IMAGE, RULE_FOOTNOTE, RULE_FENCE, RULE_INLINE, RULE_LIST, RULE_TABLE, RULE_QUOTE = "html", "image", "footnote", "fence", "inline", "list", "table", "quote"
RULE_LINK_FILE, RULE_LINK_SCHEME, RULE_SECRET, RULE_ID, RULE_MISSING, RULE_UNSUPPORTED = "link-file", "link-scheme", "secret", "duplicate-id", "missing", "unsupported"
RULES = (RULE_ENCODING, RULE_SIZE, RULE_TITLE, RULE_SUMMARY, RULE_HEADING, RULE_STRUCTURE, RULE_HTML, RULE_IMAGE, RULE_FOOTNOTE, RULE_FENCE, RULE_INLINE, RULE_LIST, RULE_TABLE,
         RULE_QUOTE, RULE_LINK_FILE, RULE_LINK_SCHEME, RULE_SECRET, RULE_ID, RULE_MISSING, RULE_UNSUPPORTED)
MANIFEST_PATH = "docs/USER-DOCS.txt"
GUIDES_DIR = "docs/guides/"
NOTE_PREFIX = "> **Note:** "
SHIPPED_DIR = "docs_shipped"
SOURCE_ENV = "FORGECOMMAND_DOCS_SOURCE"

# TEMPORARY (FC-40.2): listed documents that do not lint clean yet.  They are shown only after their content work; a test fails when a file here lints clean (remove it from this list)
# or when a listed file outside this list has a finding.  Nothing is left out silently.
LINT_ALLOWANCE = frozenset({
})

_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,95}$")
_HEADING = re.compile(r"^(#{1,})[ \t]+(.*?)[ \t]*$")
_BRACE_ID = re.compile(r"^(.*?)[ \t]+\{#[^{}]*\}$")      # the retired ``## Title {#id}`` form: refused, never read
ALIASES_NAME = "USER-DOC-ALIASES.json"
ALIASES_PATH = "docs/" + ALIASES_NAME
_BULLET = re.compile(r"^[-*][ \t]+(\S.*)$")
_NUMBERED = re.compile(r"^\d{1,9}\.[ \t]+(\S.*)$")
_FENCE = re.compile(r"^```[ \t]*([A-Za-z0-9_+.-]{0,30})(?:[ \t]+not-tested=([A-Za-z0-9_-]{1,40}))?[ \t]*$")
# The closed table of reasons a command block is not run by the tests: the fence ```bash not-tested=<slug> names one.  The words are what the Docs page and the manual-runs list show.
NOT_TESTED_REASONS = {
    "needs-admin": "needs administrator rights on the machine",
    "needs-docker": "needs Docker",
    "needs-kubernetes": "needs a Kubernetes cluster",
    "needs-model-endpoint": "needs a real model endpoint",
    "needs-identity-provider": "needs a real identity provider",
    "changes-services": "changes this machine's services",
    "needs-release-bundle": "needs a release bundle",
    "needs-remote-machine": "needs a remote machine",
    "needs-person": "needs a person at a terminal",
    "needs-repository": "needs a registered repository",
    "needs-stored-key": "needs a stored key",
    "needs-password-sign-in": "needs a password sign-in",
}
_RULE_LINE = re.compile(r"^(?:-{3,}|\*{3,}|_{3,})[ \t]*$")
_TABLE_SEPARATOR = re.compile(r"^\|?[ \t]*:?-{1,}:?[ \t]*(?:\|[ \t]*:?-{1,}:?[ \t]*)*\|?[ \t]*$")
_TAG = re.compile(r"<[A-Za-z/!?]")
_ENTITY = re.compile(r"&(?:[A-Za-z][A-Za-z0-9]{1,31}|#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6});")
_ITEM_PREFIX = re.compile(r"^(?:[-*]|\d{1,9}\.)[ \t]+")
_IMAGE = re.compile(r"^!\[([^\]]*)\]\(([^()\s]+)\)$")
_IMAGE_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\.(?:png|jpg|jpeg|webp)$")
IMAGE_DIR = "images/"
_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):")
_PUNCT = set("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")


def is_document_id(value: str) -> bool:
    """Whether ``value`` has the shape of a document id (an id is never a path)."""
    return _ID.fullmatch(value) is not None


def docs_source(env: Mapping[str, str] | None = None) -> tuple[str, Path, str | None]:
    """(source name, root, note) for the user documents.  The copy shipped in the package is always the default.  ``FORGECOMMAND_DOCS_SOURCE=checkout`` reads the repository's own
    ``docs/`` instead, but only when ``docs/USER-DOCS.txt`` exists beside ``src/``; otherwise the shipped copy is used and the note says so."""
    package = Path(__file__).resolve().parent
    shipped = package / SHIPPED_DIR
    environment = os.environ if env is None else env
    if environment.get(SOURCE_ENV) != "checkout":
        return "shipped", shipped, None
    repository = package.parents[1]
    if (repository / MANIFEST_PATH).is_file() and (repository / "src").is_dir():
        return "checkout", repository, None
    return "shipped", shipped, f"{SOURCE_ENV} is set to checkout, but there is no {MANIFEST_PATH} beside src/, so the documents shipped with this install are shown."


# ====================================================================================================== findings
def is_image_name(value: str) -> bool:
    """Whether ``value`` has the shape of a served image file name (lowercase letters, digits and hyphens, then png, jpg, jpeg or webp)."""
    return _IMAGE_NAME.fullmatch(value) is not None


def image_folder(root: Path) -> Path:
    """The images folder of a documents root (the checkout or the shipped copy): ``docs/images`` beneath it."""
    return root / "docs" / "images"


def image_names(root: Path) -> frozenset[str]:
    """The names of the image files in the images folder of ``root``: regular files (never a link) whose name has the served shape.  No folder, no names."""
    folder = image_folder(root)
    try:
        return frozenset(p.name for p in folder.iterdir() if is_image_name(p.name) and p.is_file() and not p.is_symlink())
    except OSError:
        return frozenset()


def current_image_names() -> frozenset[str]:
    """The image names of the documents source in use now (the same choice ``docs_source`` makes)."""
    return image_names(docs_source()[1])


def image_file(root: Path, name: str) -> Path | None:
    """The file to serve for the image ``name`` under ``root``, or None.  The name must have the served shape and be a regular file directly in the images folder; the path is built from
    the folder and the checked name, and a link (to a file or a folder) is never followed out of the folder."""
    if not is_image_name(name):
        return None
    folder = image_folder(root)
    try:
        if folder.is_symlink() or not folder.is_dir():
            return None
        full = folder / name
        if full.is_symlink() or not full.is_file() or full.resolve().parent != folder.resolve():
            return None
    except OSError:
        return None
    return full


def _image_sources(value: Any) -> list[str]:
    """Every ``src`` of an image block in parsed blocks, in order (the blocks nest in sections and list items)."""
    found: list[str] = []
    if isinstance(value, dict):
        if value.get("type") == "image" and isinstance(value.get("src"), str):
            found.append(value["src"])
        for inner in value.values():
            found.extend(_image_sources(inner))
    elif isinstance(value, list):
        for inner in value:
            found.extend(_image_sources(inner))
    return found


def _finding(path: str, line: int, rule: str, message: str) -> dict[str, Any]:
    return {"file": path[:200], "line": line, "rule": rule, "message": " ".join(message.split())[:MAX_MESSAGE_CHARS]}


class _Sink:
    def __init__(self, path: str) -> None:
        self.path, self.items = path, []  # type: str, list[dict[str, Any]]

    def add(self, line: int, rule: str, message: str) -> None:
        if len(self.items) < MAX_FINDINGS:
            self.items.append(_finding(self.path, line, rule, message))


def document_id(path: str) -> str:
    """The id of a document from its repository-relative path (see the module text)."""
    stem = posixpath.basename(path)
    stem = stem[:-3] if stem.endswith(".md") else stem
    stem = re.sub(r"[^a-z0-9]+", "-", stem.lower()).strip("-")[:60] or "document"
    return stem if path.startswith(GUIDES_DIR) else "ref-" + stem


def slug(title: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:64]


def heading_slug(plain: str) -> str:
    """GitHub's rule: lower-case the plain heading text, delete each character that is not a letter, digit, space, hyphen or underscore, then turn spaces into hyphens."""
    kept = "".join(ch for ch in plain.lower() if ch.isalnum() or ch in " -_")
    return kept.replace(" ", "-")


def alias_file(root: Path) -> Path | None:
    """The alias record under ``root``: docs/USER-DOC-ALIASES.json in a checkout, else USER-DOC-ALIASES.json at the root of the shipped copy."""
    for candidate in (root / ALIASES_PATH, root / ALIASES_NAME):
        if candidate.is_file() and not candidate.is_symlink():
            return candidate
    return None


def read_aliases(root: Path) -> dict[str, dict[str, str]]:
    """The alias record as {document path: {old id: new id}}; empty when the file is absent or damaged (a damaged record only loses the old links)."""
    found = alias_file(root)
    if found is None:
        return {}
    try:
        data = json.loads(found.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {p: {o: n for o, n in m.items() if isinstance(o, str) and isinstance(n, str)} for p, m in data.items() if isinstance(p, str) and isinstance(m, dict)}


# ====================================================================================================== inline
def _text_of(runs: list[dict[str, Any]]) -> str:
    return "".join(run["text"] for run in runs)


def _merge(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for run in runs:
        if out and run["t"] == "text" and out[-1]["t"] == "text":
            out[-1] = {"t": "text", "text": out[-1]["text"] + run["text"]}
        elif run["text"] != "" or run["t"] != "text":
            out.append(run)
    return out


def _plain_pieces(text: str, line: int, sink: _Sink) -> str:
    """Text with escapes resolved, flagging raw HTML and character references (kept as text)."""
    out: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text) and text[i + 1] in _PUNCT:
            out.append(text[i + 1])
            i += 2
            continue
        if ch == "<" and _TAG.match(text, i):
            sink.add(line, RULE_HTML, "Raw HTML is not allowed; it is shown as plain text. Write the words, or put a literal < after a backslash.")
        elif ch == "&" and _ENTITY.match(text, i):
            sink.add(line, RULE_HTML, "A character reference such as &lt; is not allowed; it is shown as written. Type the character itself, or put a backslash before the &.")
        out.append(ch)
        i += 1
    return "".join(out)


def _find_close(text: str, mark: str, start: int) -> int:
    i = start
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text):
            i += 2
            continue
        if text.startswith(mark, i):
            if mark == "*" and text.startswith("**", i):
                i += 2
                continue
            return i
        i += 1
    return -1


def _link_target(text: str, start: int) -> tuple[str, int] | None:
    """The target of ``](target)`` starting at ``start`` (just after the open parenthesis) and the index after the ``)``."""
    depth, end = 1, start
    while end < len(text) and depth:
        depth += {"(": 1, ")": -1}.get(text[end], 0)
        end += 1
    if depth:
        return None
    target = text[start:end - 1]
    if not target or any(c.isspace() for c in target):
        return None
    return target, end


def inline(text: str, line: int, sink: _Sink, path: str, known: dict[str, str] | None) -> list[dict[str, Any]]:
    """The runs of an inline text.  ``known`` maps repository paths of the set to document ids (None: links are not resolved)."""
    runs: list[dict[str, Any]] = []
    buf: list[str] = []

    def flush() -> None:
        if buf:
            runs.append({"t": "text", "text": _plain_pieces("".join(buf), line, sink)})
            buf.clear()

    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text):
            buf.append(text[i:i + 2])
            i += 2
            continue
        if ch == "`":
            close = text.find("`", i + 1)
            if close <= i + 1:
                sink.add(line, RULE_INLINE, "A backtick has no closing backtick (or the code is empty). Close it, or put a backslash before the backtick.")
                buf.append(ch)
                i += 1
                continue
            flush()
            runs.append({"t": "code", "text": text[i + 1:close]})
            i = close + 1
            continue
        if ch == "*":
            mark = "**" if text.startswith("**", i) else "*"
            close = _find_close(text, mark, i + len(mark))
            if close <= i + len(mark):
                sink.add(line, RULE_INLINE, "An asterisk has no closing asterisk. Close the bold or italic, or put a backslash before the asterisk.")
                buf.append(text[i:i + len(mark)])
                i += len(mark)
                continue
            flush()
            runs.append({"t": "bold" if mark == "**" else "italic", "text": _plain_pieces(text[i + len(mark):close], line, sink)})
            i = close + len(mark)
            continue
        if ch == "!" and text.startswith("![", i):
            sink.add(line, RULE_IMAGE, "An image must be on a line of its own, as a file in the documents' images folder. Move it out of the sentence.")
            buf.append(ch)
            i += 1
            continue
        if ch == "[":
            if text.startswith("[^", i):
                sink.add(line, RULE_FOOTNOTE, "Footnotes are not allowed. Put the note in the sentence or in a Note block.")
                buf.append(ch)
                i += 1
                continue
            close = _find_close(text, "]", i + 1)
            parsed = _link_target(text, close + 2) if close > i and text.startswith("](", close) else None
            if parsed is None:
                sink.add(line, RULE_INLINE, "A square bracket is not part of a link of the form [label](address). Write the link in full, or put a backslash before the bracket.")
                buf.append(ch)
                i += 1
                continue
            flush()
            runs.extend(_link_runs(_plain_pieces(text[i + 1:close], line, sink), parsed[0], line, sink, path, known))
            i = parsed[1]
            continue
        buf.append(ch)
        i += 1
    flush()
    return _merge(runs)


def _link_runs(label: str, target: str, line: int, sink: _Sink, path: str, known: dict[str, str] | None) -> list[dict[str, Any]]:
    scheme = _SCHEME.match(target)
    if scheme:
        if scheme.group(1).lower() in ("http", "https"):
            return [{"t": "link", "text": label, "href": target, "external": True}]
        sink.add(line, RULE_LINK_SCHEME, f"A link with the scheme {scheme.group(1).lower()}: is not allowed; only http, https and links to other documents are. The label is shown as text.")
        return [{"t": "text", "text": label}]
    base, _, anchor = target.partition("#")
    if base == "":
        return [{"t": "doc", "text": label, "doc": "", "anchor": anchor}]
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(path), base))
    if known is None or resolved not in known:
        sink.add(line, RULE_LINK_FILE, f"The link to {base[:80]} points to a file that is not in the document list (docs/USER-DOCS.txt). Link to a listed document, or remove the link.")
        return [{"t": "text", "text": label}]
    return [{"t": "doc", "text": label, "doc": known[resolved], "anchor": anchor}]


def _with_runs(block: dict[str, Any], runs: list[dict[str, Any]]) -> dict[str, Any]:
    block["text"] = _text_of(runs)
    if not (len(runs) == 1 and runs[0]["t"] == "text") and runs:
        block["runs"] = runs
    return block


# ====================================================================================================== blocks
def _starts_block(line: str) -> bool:
    return bool(line.startswith("```") or line.startswith("#") or line.startswith(">") or line.startswith("|") or _BULLET.fullmatch(line) or _NUMBERED.fullmatch(line) or _RULE_LINE.fullmatch(line))


def _cells(line: str) -> list[str]:
    body = line.strip()
    body = body[1:] if body.startswith("|") else body
    body = body[:-1] if body.endswith("|") and not body.endswith("\\|") else body
    cells, cur, i = [], [], 0
    while i < len(body):
        if body[i] == "\\" and i + 1 < len(body) and body[i + 1] == "|":
            cur.append("|")
            i += 2
            continue
        if body[i] == "|":
            cells.append("".join(cur).strip())
            cur = []
        else:
            cur.append(body[i])
        i += 1
    cells.append("".join(cur).strip())
    return cells


def _plain_cell(runs: list[dict[str, Any]]) -> bool:
    return not runs or (len(runs) == 1 and runs[0]["t"] == "text")


def _paragraph_block(joined: str, number: int, sink: _Sink, path: str, known: dict[str, str] | None) -> dict[str, Any]:
    """A paragraph, or an image block when the whole paragraph is one image."""
    image = _IMAGE.fullmatch(joined)
    if image:
        alt, target = _plain_pieces(image.group(1), number, sink).strip(), image.group(2)
        name = target[len(IMAGE_DIR):] if target.startswith(IMAGE_DIR) else ""
        if alt and _IMAGE_NAME.fullmatch(name):
            return {"type": "image", "src": target, "alt": alt}
        sink.add(number, RULE_IMAGE, "An image must be a file in the documents' images folder, written as ![short description](images/name.png). "
                                     "The name uses lowercase letters, digits and hyphens and ends in png, jpg, jpeg or webp.")
        return {"type": "p", "text": joined}
    return _with_runs({"type": "p"}, inline(joined, number, sink, path, known))


def _code_block(fence: re.Match[str], text: str, number: int, sink: _Sink) -> dict[str, Any]:
    """A code block from its opening fence; ``not-tested=<slug>`` adds ``not_tested`` when the slug is in the table and the block is bash."""
    block: dict[str, Any] = {"type": "code", "language": fence.group(1), "text": text}
    slug = fence.group(2)
    if slug is None:
        return block
    if fence.group(1) != "bash":
        sink.add(number, RULE_FENCE, "The not-tested marker belongs on a bash block, the only kind the tests run. Remove it, or change the language word to bash.")
    elif slug not in NOT_TESTED_REASONS:
        sink.add(number, RULE_FENCE, f"The reason {slug} is not in the list. Use one of: {', '.join(NOT_TESTED_REASONS)}.")
    else:
        block["not_tested"] = slug
        block["not_tested_reason"] = NOT_TESTED_REASONS[slug]
    return block


def _child_blocks(child: list[str], numbers: list[int], sink: _Sink, path: str, known: dict[str, str] | None) -> list[dict[str, Any]]:
    """The blocks of the lines under one list item (the item's indent already removed): paragraphs, notes and code fences."""
    out: list[dict[str, Any]] = []
    n, i = len(child), 0
    while i < n:
        line, number = child[i], numbers[i]
        if not line.strip():
            i += 1
            continue
        fence = _FENCE.fullmatch(line)
        if line.startswith("```"):
            end = next((j for j in range(i + 1, n) if child[j] == "```"), -1) if fence else -1
            if not fence or end < 0:
                sink.add(number, RULE_FENCE, "A code fence is not closed (or its opening line has more than a language word). Add a closing line of three backticks.")
                break
            out.append(_code_block(fence, "\n".join(child[i + 1:end]), number, sink))
            i = end + 1
            continue
        if line.startswith(">"):
            j = i
            while j < n and child[j].startswith(">"):
                j += 1
            if line.startswith(NOTE_PREFIX):
                parts = [line[len(NOTE_PREFIX):]] + [child[k][1:].strip() for k in range(i + 1, j)]
                out.append(_with_runs({"type": "note"}, inline(" ".join(p for p in parts if p), number, sink, path, known)))
            else:
                sink.add(number, RULE_QUOTE, "Only a quote that starts with > **Note:** is allowed. Start it that way, or make it a paragraph.")
            i = j
            continue
        if _BULLET.fullmatch(line) or _NUMBERED.fullmatch(line):
            sink.add(number, RULE_LIST, "Nested lists are not allowed. Make it a separate list, or write it as a paragraph under the item.")
            while i < n and child[i].strip() and (_BULLET.fullmatch(child[i]) or _NUMBERED.fullmatch(child[i])):
                i += 1
            continue
        if _starts_block(line):
            sink.add(number, RULE_LIST, "Under a list item only a paragraph, a Note or a code block is allowed. Move this out of the list, or remove it.")
            i += 1
            continue
        j = i
        while j < n and child[j].strip() and (j == i or not _starts_block(child[j])):
            j += 1
        out.append(_paragraph_block(" ".join(child[k].strip() for k in range(i, j)), number, sink, path, known))
        i = j
    return out


def _list_block(lines: list[str], i: int, kind: str, sink: _Sink, path: str, known: dict[str, str] | None) -> tuple[dict[str, Any], int]:
    """The ``list`` or ``steps`` block that starts at line index ``i`` and the index of the first line after it."""
    matcher = _BULLET if kind == "list" else _NUMBERED
    n = len(lines)
    items: list[list[dict[str, Any]]] = []
    children: list[list[dict[str, Any]]] = []
    start = 1
    j = i
    while j < n:
        current_line = lines[j].rstrip()
        found = matcher.fullmatch(current_line)
        if not found:
            break
        prefix = _ITEM_PREFIX.match(current_line)
        indent = prefix.end() if prefix else 2
        if not items and kind == "steps":
            start = int(current_line.split(".", 1)[0])
        items.append(inline(found.group(1), j + 1, sink, path, known))
        pad = " " * indent
        child: list[str] = []
        numbers: list[int] = []
        in_fence = False
        k = j + 1
        while k < n:
            text_line = lines[k].rstrip()
            if in_fence:
                if text_line.startswith(pad):
                    stripped = text_line[indent:]
                    in_fence = stripped != "```"
                elif text_line == "":
                    stripped = ""
                else:
                    break
            elif text_line == "":
                ahead = next((m for m in range(k + 1, n) if lines[m].strip()), -1)
                if ahead < 0 or not lines[ahead].startswith(pad):
                    break
                stripped = ""
            elif text_line.startswith(pad):
                stripped = text_line[indent:]
                if stripped.startswith((" ", "\t")):
                    sink.add(k + 1, RULE_LIST, "This line is indented further than the item's text, which would make a nested list or code block. Nested lists are not allowed; "
                                               "line it up with the item's text.")
                    k += 1
                    continue
                in_fence = _FENCE.fullmatch(stripped) is not None
            elif text_line.startswith((" ", "\t")):
                sink.add(k + 1, RULE_LIST, "This line is not indented to line up with the item's text. Indent it by the same amount, or end the list.")
                k += 1
                continue
            else:
                break
            child.append(stripped)
            numbers.append(k + 1)
            k += 1
        children.append(_child_blocks(child, numbers, sink, path, known))
        j = k
        while j > i and not lines[j - 1].strip():
            j -= 1
    block: dict[str, Any] = {"type": kind, "items": [_text_of(r) for r in items]}
    if kind == "steps" and start != 1:
        block["start"] = start
    if any(not (len(r) == 1 and r[0]["t"] == "text") for r in items):
        block["runs"] = items
    if any(children):
        block["item_blocks"] = children
    return block, j


def parse_text(path: str, text: str, known: dict[str, str] | None = None, aliases: Mapping[str, str] | None = None) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """(document, findings) for the text of one file.  The document is always built as far as it can be; callers treat any finding as a failure.  ``aliases`` is {old id: new id}
    for this document; the document carries it as ``aliases``, and a new id that is not a ``##`` or ``###`` heading id of the document is a finding."""
    sink = _Sink(path)
    lines = text.splitlines()
    title: str | None = None
    summary: str | None = None
    sections: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    last_level = 0
    ids: set[str] = set()
    slug_counts: dict[str, int] = {}
    n = len(lines)
    i = 0

    def place(block: dict[str, Any], number: int) -> None:
        nonlocal summary
        if current is not None:
            current["blocks"].append(block)
        elif title is not None and summary is None and block["type"] == "p":
            summary = block["text"]
        else:
            sink.add(number, RULE_STRUCTURE, "Text before the first ## section must be one summary paragraph after the # title. Move it into a section.")

    while i < n:
        raw = lines[i]
        number = i + 1
        line = raw.rstrip()
        if not line.strip():
            i += 1
            continue
        if title is None and not line.startswith("# "):
            sink.add(number, RULE_TITLE, "The document must start with a single # title line.")
            title = ""
        fence = _FENCE.fullmatch(line)
        if line.startswith((" ", "\t")) and line.lstrip().startswith("```"):
            sink.add(number, RULE_FENCE, "A code fence must start at the left edge of the line, not inside a list or indented. Move it out of the list.")
            i += 1
            continue
        if line.startswith("```"):
            end = next((j for j in range(i + 1, n) if lines[j].rstrip() == "```"), -1) if fence else -1
            if not fence or end < 0:
                sink.add(number, RULE_FENCE, "A code fence is not closed (or its opening line has more than a language word). Add a closing line of three backticks.")
                i = n if fence else i + 1
                continue
            place(_code_block(fence, "\n".join(lines[i + 1:end]), number, sink), number)
            i = end + 1
            continue
        heading = _HEADING.fullmatch(line)
        if heading:
            level = len(heading.group(1))
            body = heading.group(2)
            braced = _BRACE_ID.fullmatch(body)
            if braced:
                sink.add(number, RULE_HEADING, "Remove the {#id} from this heading. The link id now comes from the heading text.")
                body = braced.group(1)
            runs = inline(body, number, sink, path, known)
            plain = _text_of(runs)
            base = heading_slug(plain)
            repeats = slug_counts.get(base, 0)
            slug_counts[base] = repeats + 1
            hid = f"{base}-{repeats}" if repeats else base
            if level == 1:
                if title:
                    sink.add(number, RULE_TITLE, "A second # title. Use ## for sections; a document has one # title.")
                elif title is None or title == "":
                    title = plain or "(untitled)"
                    if not plain:
                        sink.add(number, RULE_TITLE, "The # title is empty.")
                last_level = max(last_level, 1)
            elif level > 3:
                sink.add(number, RULE_HEADING, "Headings deeper than ### are not allowed. Use a list or bold text instead.")
            elif level > last_level + 1:
                sink.add(number, RULE_HEADING, f"A heading skips a level (a {'#' * level} heading after level {last_level}). Add the missing level.")
            if 2 <= level <= 3 and level <= last_level + 1:
                last_level = level
                if not _ID.fullmatch(hid):
                    sink.add(number, RULE_HEADING, "This heading makes no usable link id. Use letters, digits and spaces in it.")
                    hid = hid or "section"
                if hid in ids:
                    sink.add(number, RULE_ID, f"The heading id {hid} is used twice in this document. Reword one of the headings.")
                ids.add(hid)
                if level == 2:
                    current = {"id": hid, "title": plain, "blocks": []}
                    sections.append(current)
                else:
                    place({"type": "heading", "id": hid, "text": plain}, number)
            i += 1
            continue
        if _RULE_LINE.fullmatch(line):
            sink.add(number, RULE_UNSUPPORTED, "Horizontal rules are not allowed. Remove the line.")
            i += 1
            continue
        if line.startswith(">"):
            j = i
            while j < n and lines[j].startswith(">"):
                j += 1
            first = lines[i].rstrip()
            if first.startswith(NOTE_PREFIX):
                parts = [first[len(NOTE_PREFIX):]] + [lines[k][1:].strip() for k in range(i + 1, j)]
                place(_with_runs({"type": "note"}, inline(" ".join(p for p in parts if p), number, sink, path, known)), number)
            else:
                sink.add(number, RULE_QUOTE, "Only a quote that starts with > **Note:** is allowed. Start it that way, or make it a paragraph.")
            i = j
            continue
        if line.startswith("|"):
            j = i
            while j < n and lines[j].startswith("|"):
                j += 1
            rows = [lines[k].rstrip() for k in range(i, j)]
            if len(rows) < 2 or not _TABLE_SEPARATOR.fullmatch(rows[1]):
                sink.add(number, RULE_TABLE, "A table needs a header row and a |---| row under it.")
            else:
                header_runs = [inline(c, number, sink, path, known) for c in _cells(rows[0])]
                header = [_text_of(r) for r in header_runs]
                body_rows = []
                body_runs = []
                for offset, row in enumerate(rows[2:], 2):
                    row_runs = [inline(c, number + offset, sink, path, known) for c in _cells(row)]
                    if len(row_runs) != len(header):
                        sink.add(number + offset, RULE_TABLE, f"This table row has {len(row_runs)} cells but the header has {len(header)}.")
                    body_rows.append([_text_of(r) for r in row_runs])
                    body_runs.append(row_runs)
                table: dict[str, Any] = {"type": "table", "header": header, "rows": body_rows}
                if not all(_plain_cell(r) for r in header_runs):
                    table["header_runs"] = [None if _plain_cell(r) else r for r in header_runs]
                if any(not _plain_cell(r) for row_runs in body_runs for r in row_runs):
                    table["row_runs"] = [[None if _plain_cell(r) else r for r in row_runs] for row_runs in body_runs]
                place(table, number)
            i = j
            continue
        bullet, numbered = _BULLET.fullmatch(line), _NUMBERED.fullmatch(line)
        if bullet or numbered:
            block, j = _list_block(lines, i, "list" if bullet else "steps", sink, path, known)
            place(block, number)
            i = j
            continue
        j = i
        while j < n and lines[j].strip() and (j == i or not _starts_block(lines[j].rstrip())):
            j += 1
        joined = " ".join(lines[k].strip() for k in range(i, j))
        place(_paragraph_block(joined, number, sink, path, known), number)
        i = j
    if title is None or title == "":
        if not any(f["rule"] == RULE_TITLE for f in sink.items):
            sink.add(1, RULE_TITLE, "The document must start with a single # title line.")
    elif summary is None:
        sink.add(1, RULE_SUMMARY, "The # title must be followed by a one-paragraph summary before the first ## section.")
    kept = {old: new for old, new in sorted((aliases or {}).items())}
    for old, new in kept.items():
        if new not in ids:
            sink.add(1, RULE_MISSING, f"The alias {old} points to {new}, which is not a ## or ### heading id in this document. Correct the alias or remove it.")
    doc = {"id": document_id(path), "title": title or "", "summary": summary or "", "sections": sections, "aliases": kept}
    return doc, sink.items


_PLACEHOLDER_WORDS = ("example", "redacted")


def _is_placeholder(value: str) -> bool:
    """A value that plainly stands for a secret rather than being one: <angle brackets>, example, redacted, your-..., or only * or only . characters."""
    value = value.strip().strip("\"'`").strip()
    if not value:
        return False
    if len(value) > 2 and value.startswith("<") and value.endswith(">"):
        return True
    return value.lower() in _PLACEHOLDER_WORDS or value.lower().startswith("your-") or set(value) == {"*"} or set(value) == {"."}


def _redacted_values(line: str) -> list[str]:
    """The spans of ``line`` that ``security.redact_text`` replaced (the values it takes for secrets).  The redacted line is the original with each span replaced by the marker, so the text
    between markers is found again in the original, in order."""
    redacted = redact_text(line)
    if redacted == line:
        return []
    pieces = redacted.split(REDACTION_MARKER)
    match = re.fullmatch("(.*?)".join(re.escape(piece) for piece in pieces), line, re.DOTALL) if len(pieces) > 1 else None
    if match is None:
        return [line]          # cannot tell what was replaced: treat the whole line as the value, which is never a placeholder
    return list(match.groups())


def _is_real_secret_hit(line: str) -> bool:
    """A generic "secret-like value" hit is a finding unless every redacted value is a placeholder."""
    values = _redacted_values(line)
    return not values or not all(_is_placeholder(v) for v in values)


def lint_bytes(path: str, data: bytes, known: dict[str, str] | None = None, images: frozenset[str] | None = None,
               aliases: Mapping[str, str] | None = None) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """(document or None, findings) for the bytes of a file: size and encoding first, then the secret scan, then the reader.  ``images`` holds the names of the files in the images folder;
    an image block that names a file not in it is a finding (None: the files are not checked)."""
    if len(data) > MAX_BYTES:
        return None, [_finding(path, 1, RULE_SIZE, f"The file is larger than {MAX_BYTES // 1024} KB. Split it into smaller documents.")]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None, [_finding(path, 1, RULE_ENCODING, "The file is not valid UTF-8 text. Save it as UTF-8.")]
    document, findings = parse_text(path, text, known, aliases)
    text_lines = text.splitlines()
    if images is not None:
        for src in dict.fromkeys(_image_sources(document)):
            name = src[len(IMAGE_DIR):]
            if name not in images:
                line = next((n for n, raw in enumerate(text_lines, 1) if f"]({src})" in raw), 1)
                findings.append(_finding(path, line, RULE_IMAGE, f"The image {name} is not in the documents' images folder. Add the file to docs/images or correct the name."))
    _status, _summary, secrets = documents_module.scan(data, "text/markdown")
    for item in secrets:
        if item["rule"] == "secret-like value" and not _is_real_secret_hit(text_lines[int(item["line"]) - 1]):
            continue
        findings.append(_finding(path, int(item["line"]), RULE_SECRET, f"This line looks like it holds a secret ({item['rule']}). Remove it; a document is shown to every reader."))
    findings.sort(key=lambda f: (f["line"], f["rule"]))
    return document, findings[:MAX_FINDINGS]


# ====================================================================================================== the set
def read_manifest(text: str) -> list[str]:
    """The listed paths, in the order of the list (the index order; the Docs page lists titles A to Z, issue row 88): one per line, ``#`` starts a comment (a whole line, or after the path)."""
    out: list[str] = []
    for raw in text.splitlines():
        entry = raw.split("#", 1)[0].strip()
        if entry:
            out.append(entry)
    return out


def lint_manifest(root: Path, paths: Iterable[str] | None = None, aliases: Mapping[str, Mapping[str, str]] | None = None
                  ) -> tuple[dict[str, dict[str, Any] | None], dict[str, list[dict[str, Any]]]]:
    """(documents by path, findings by path) for every file the manifest lists, read from the repository ``root``.  Reads nothing outside ``root``.  ``aliases`` is {path: {old id: new id}};
    when None it is read from the alias record under ``root``."""
    if aliases is None:
        aliases = read_aliases(root)
    listed = list(paths) if paths is not None else read_manifest((root / MANIFEST_PATH).read_text(encoding="utf-8"))
    known = {p: document_id(p) for p in listed}
    images = image_names(root)
    documents: dict[str, dict[str, Any] | None] = {}
    findings: dict[str, list[dict[str, Any]]] = {}
    seen: dict[str, str] = {}
    for path in listed:
        full = (root / path).resolve()
        if (root / path).is_symlink() or not full.is_relative_to(root.resolve()) or posixpath.isabs(path) or ".." in path.split("/"):
            documents[path], findings[path] = None, [_finding(path, 1, RULE_MISSING, "The path is not inside the repository. Remove it from the list.")]
            continue
        if not full.is_file():
            documents[path], findings[path] = None, [_finding(path, 1, RULE_MISSING, "The file named in the list does not exist. Add the file or remove it from the list.")]
            continue
        document, found = lint_bytes(path, full.read_bytes(), known, images, aliases.get(path))
        other = seen.setdefault(known[path], path)
        if other != path:
            found.append(_finding(path, 1, RULE_ID, f"The document id {known[path]} is already used by {other}. Rename one file."))
        documents[path], findings[path] = document, found
    return documents, findings
