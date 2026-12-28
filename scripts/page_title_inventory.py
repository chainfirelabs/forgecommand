#!/usr/bin/env python3
"""List every page, card and sub-card title the product pages draw, one "page: title" per line.

The page is the template file's name without its ending. The titles come from h1 to h6 and class "card-title" elements in
templates/*.html, and from the title arguments that templates/*.js passes to a card builder or to a heading element.

Not titles: headings inside a dialog (class "sheet"), headings hidden from the screen (class "visually-hidden"), the
WAITING words and the HTML_PLACEHOLDERS a script overwrites with data. Titles the controller sends are data too.

Telling a written title from one built from data, for the title argument of a script call:
  - a quoted string is a title, and so are literals joined with "+";
  - each side of a ?: choice is judged on its own;
  - literal text joined to a value with "+" is built from data and is left out;
  - anything else (a name, a property, a call, an "a||b") has to be listed in NOT_WRITTEN with the reason.
A call the script cannot place, an unlisted expression or a listed line that no longer matches stops it with an error.
"""
from __future__ import annotations

import re
import sys
from html.parser import HTMLParser
from pathlib import Path

TEMPLATES = Path(__file__).resolve().parent.parent / "src" / "forgecommand" / "templates"

# Card builders by script: name of the function, position of its title argument.  A new builder goes here.
BUILDERS = {
    "admin.js": {"aboutCard": 0, "card": 0, "infoCard": 0, "maintCard": 1, "fleetCardBox": 1},
    "fleet.js": {"cardBox": 1},
    "status.js": {"cardBox": 1},
    "theme.js": {},
    "skills.js": {"head": 0},
}
CARD_NAMES = frozenset({"aboutCard", "card", "cardBox", "infoCard", "maintCard", "fleetCardBox"})
SHARED_MEMBER_BUILDERS = {("ForgeCards", "card"): 1}      # window.ForgeCards.card(key, title, ...), from any script
ELEMENT_MAKERS = {"el": 2, "make": 2, "codeEl": 2, "codeText": 2, "createElement": 2}      # (tag, class, text)
SELECTORS = frozenset({"querySelector", "querySelectorAll", "closest", "matches"})

# Headings in the markup whose text a script replaces with data before anyone reads it: (page, id).
HTML_PLACEHOLDERS = frozenset({
    ("agent-map", "map-panel-title"),
    ("dashboard", "greeting"),
    ("docs", "docs-title"),
})

# Title arguments that are not written titles: (script, enclosing function, expression) and why.
PASSED_ON = "a builder passing on its own title argument; its calls are read"
NAME = "the name or id of a record"
SERVED = "words the controller sends"
NOT_WRITTEN: dict[tuple[str, str, str], str] = {
    ("account.js", "drawSession", "entry.device||'A browser'"): "the name of a device, with a stand-in",
    ("admin.js", "aboutCard", "title"): PASSED_ON,
    ("admin.js", "assessmentCard", "item.name||item.id"): NAME,
    ("admin.js", "card", "title"): PASSED_ON,
    ("admin.js", "connectionCard", "connection.name||connection.id"): NAME,
    ("admin.js", "fleetCardBox", "title"): PASSED_ON,
    ("admin.js", "infoCard", "title"): PASSED_ON,
    ("admin.js", "planTemplateCard", "item.template_id"): NAME,
    ("admin.js", "renderAdapters", "item.adapter_id"): NAME,
    ("admin.js", "renderClusters", "cluster.cluster_id"): NAME,
    ("admin.js", "renderDevices", "device.device"): NAME,
    ("admin.js", "renderDevices", "name"): NAME,
    ("admin.js", "renderGroups", "group.label||group.group_id"): NAME,
    ("admin.js", "renderKeys", "key.name"): NAME,
    ("admin.js", "renderLimits", "pool.pool_id"): NAME,
    ("admin.js", "renderModels", "heading"): "the name and id of a record, joined before the call",
    ("admin.js", "renderPreviews", "preview.title"): SERVED,
    ("admin.js", "renderSettings", "settingName(row)"): "the name of a setting, looked up from its key",
    ("admin.js", "renderSharing", "project.project"): NAME,
    ("admin.js", "renderSshMachines", "machine.machine_id"): NAME,
    ("admin.js", "skillCard", "skill.name||skill.id"): NAME,
    ("dashboard.js", "activityRow", "<no text>"): "an agent's name and state, added as parts",
    ("dashboard.js", "buildCard", "view.text"): "the text of a request",
    ("status.js", "groupHeading", "<no text>"): "a request's title as a link, or the fixed no-request wording, added as parts",
    ("dashboard.js", "groupTasks", "name"): NAME,
    ("docs.js", "drawBlock", "block.text"): "a heading of the document being read",
    ("docs.js", "drawDoc", "doc.title"): "the title of the document being read",
    ("docs.js", "drawDoc", "section.title"): "a heading of the document being read",
    ("review.js", "listCard", "title.short||'A request with no text'"): "the text of a request, with a stand-in",
    ("review.js", "renderTask", "task.title"): "the title of a step",
    ("sidebar.js", "ensureSheet", "<no text>"): "the heading of a dialog",
    ("skills.js", "head", "title"): PASSED_ON,
    ("skills.js", "renderConnections", "connection.name||connection.id"): NAME,
    ("skills.js", "renderOffers", "offer.name||offer.id"): NAME,
    ("skills.js", "renderSkills", "skill.name||skill.id"): NAME,
    ("skills.js", "starterCard", "offer.name||offer.id"): NAME,
    ("status.js", "cardBox", "title"): PASSED_ON,
    ("status.js", "drawHealthRow", "row.label"): SERVED,
    ("status.js", "tdGroup", "title"): "a group heading inside the task details dialog; headings in a dialog are not titles",
    ("theme.js", "card", "<no text>"): "the heading element of a card; its title is the card-title element inside",
    ("theme.js", "card", "title"): PASSED_ON,
}

WAITING = frozenset({"Loading…"})      # shown only until the page has its data

HEADING = re.compile(r"h[1-6]")
VOID = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"})
TOKEN = re.compile(
    r"(?P<space>\s+)|(?P<comment>//[^\n]*|/\*.*?\*/)|(?P<str>'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\")"
    r"|(?P<name>[A-Za-z_$][\w$]*)|(?P<num>\d[\w.]*)"
    r"|(?P<punct>\?\?=?|\?\.(?!\d)|\.\.\.|=>|===|!==|==|!=|<=|>=|&&=?|\|\|=?|\+\+|--|[-+*%^&|]=|\*\*|[{}()\[\];,.?:+\-*%^&|!~<>=#@])",
    re.DOTALL)
REGEX = re.compile(r"/(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\[\n])+/[a-z]*")
BEFORE_REGEX = frozenset({"return", "typeof", "case", "delete", "void", "in", "of", "new", "throw", "else"})


class InventoryError(Exception):
    """The script met something it cannot classify."""


def template_end(source: str, start: int) -> int:
    """The index after the backquoted literal that starts at start."""
    at, depth = start + 1, 0
    while at < len(source):
        char = source[at]
        if char == "\\":
            at += 2
            continue
        if depth == 0 and char == "`":
            return at + 1
        if depth == 0 and source.startswith("${", at):
            depth, at = 1, at + 2
            continue
        if depth:
            if char == "`":
                at = template_end(source, at)
                continue
            if char in "'\"":
                quoted = TOKEN.match(source, at)
                if quoted and quoted.lastgroup == "str":
                    at = quoted.end()
                    continue
            depth += {"{": 1, "}": -1}.get(char, 0)
        at += 1
    raise InventoryError("a backquoted literal does not end")


def tokens(source: str) -> list[tuple[str, str, int]]:
    """(kind, text, line) for each token of a script; comments and space are dropped."""
    out: list[tuple[str, str, int]] = []
    at, line = 0, 1
    while at < len(source):
        char = source[at]
        match = None
        if char == "`":
            kind, end = "template", template_end(source, at)
        elif char == "/" and source[at + 1:at + 2] not in ("/", "*"):
            last = out[-1] if out else ("punct", "(", 0)
            divides = last[1] in (")", "]", "}") or last[0] in ("str", "num", "template") or (last[0] == "name" and last[1] not in BEFORE_REGEX)
            match = None if divides else REGEX.match(source, at)
            kind, end = ("regex", match.end()) if match else ("punct", at + 1)
        else:
            match = TOKEN.match(source, at)
            if not match:
                raise InventoryError(f"line {line}: cannot read the script at {source[at:at + 20]!r}")
            kind, end = match.lastgroup, match.end()
        text = source[at:end]
        if kind not in ("space", "comment"):
            out.append((kind, text, line))
        line += text.count("\n")
        at = end
    return out


def literal(token: tuple[str, str, int]) -> str | None:
    """The words of a quoted string, or of a backquoted one without a value in it."""
    kind, text, _line = token
    if kind == "str" or (kind == "template" and "${" not in text):
        return re.sub(r"\\u([0-9a-fA-F]{4})|\\(.)", lambda m: chr(int(m[1], 16)) if m[1] else m[2], text[1:-1])
    return None


def depths(expression):
    """(index, token, depth) with brackets counted; a bracket sits at its outer depth."""
    depth = 0
    for index, token in enumerate(expression):
        if token[1] in (")", "]", "}"):
            depth -= 1
        yield index, token, depth
        if token[1] in ("(", "[", "{"):
            depth += 1


def classify(expression) -> tuple[list[str], list[str], bool]:
    """(written titles, expressions that need a NOT_WRITTEN line, whether some of it is text joined to a value)."""
    while expression and expression[0][1] == "(" and expression[-1][1] == ")" and all(d > 0 for _i, _t, d in list(depths(expression))[1:-1]):
        expression = expression[1:-1]
    asked, nested = None, 0
    for index, token, depth in depths(expression):
        if depth or token[1] not in ("?", ":"):
            continue
        if token[1] == "?":
            if asked is None:
                asked = index
            else:
                nested += 1
        elif asked is not None:
            if nested:
                nested -= 1
                continue
            first, second = classify(expression[asked + 1:index]), classify(expression[index + 1:])
            return first[0] + second[0], first[1] + second[1], first[2] or second[2]
    cuts = [index for index, token, depth in depths(expression) if not depth and token[1] == "+"]
    if cuts:
        parts = [classify(expression[a + 1:b]) for a, b in zip([-1, *cuts], [*cuts, len(expression)], strict=True)]
        written = [bool(p[0]) and not p[1] and not p[2] for p in parts]
        if all(written):
            joined = [""]
            for part in parts:
                joined = [head + tail for head in joined for tail in part[0]]
            return joined, [], False
        if any(written) or any(p[2] for p in parts):
            return [], [], True
    if len(expression) == 1:
        words = literal(expression[0])
        if words is not None:
            return ([words] if words.strip() else []), ([] if words.strip() else ["''"]), False
        if expression[0][0] == "template" and re.sub(r"\$\{[^}]*\}", "", expression[0][1][1:-1]).strip():
            return [], [], True
    text = ""
    for token in expression:
        gap = " " if text and (text[-1].isalnum() or text[-1] == "_") and (token[1][0].isalnum() or token[1][0] == "_") else ""
        text += gap + token[1]
    return [], [text], False


def call_arguments(stream, opening: int):
    """The arguments of the call whose "(" is at opening, each a list of tokens."""
    arguments, current = [], []
    for _index, token, depth in depths(stream[opening:]):
        if depth == 0 and token[1] == ")":
            return [*arguments, current] if current or arguments else []
        if depth == 1 and token[1] == ",":
            arguments.append(current)
            current = []
        elif depth:
            current.append(token)
    raise InventoryError(f"line {stream[opening][2]}: a call does not end")


def title_position(name: str, script: str, stream, index: int, arguments) -> tuple[int | None, str]:
    """Which argument of this call is a title (None: the call draws none), or why the call cannot be placed."""
    member = index > 0 and stream[index - 1][1] in (".", "?.")
    if member and index > 1 and (stream[index - 2][1], name) in SHARED_MEMBER_BUILDERS:
        return SHARED_MEMBER_BUILDERS[(stream[index - 2][1], name)], ""
    if not member and name in BUILDERS.get(script, {}):
        return BUILDERS[script][name], ""
    if not member and name in CARD_NAMES and not (script == "theme.js" and name == "card"):
        return None, f"{name}() is not a builder listed for this script"
    # an element maker may choose its tag inside brackets; elsewhere only a tag written directly as the argument counts
    tags = [literal(token) for _i, token, depth in depths(arguments[0]) if not depth or name in ELEMENT_MAKERS] if arguments else []
    if any(tag and HEADING.fullmatch(tag) for tag in tags):
        if name in SELECTORS:
            return None, ""
        return (ELEMENT_MAKERS[name], "") if name in ELEMENT_MAKERS else (None, f"{name}() takes a heading tag and is not a listed element maker")
    classes = literal(arguments[1][0]) if name in ELEMENT_MAKERS and len(arguments) > 1 and len(arguments[1]) == 1 else None
    if classes and "card-title" in classes.split():
        return ELEMENT_MAKERS[name], ""
    return None, ""


def scan_js(script: str, source: str, used: set | None = None) -> list[str]:
    """The written titles of one script, in the order drawn; raises InventoryError on anything it cannot classify."""
    stream = tokens(source)
    titles: list[str] = []
    problems: list[str] = []
    functions: list[str | None] = []
    pending: tuple[str, int] | None = None
    round_depth = 0
    for index, (kind, text, line) in enumerate(stream):
        following = stream[index + 1][1] if index + 1 < len(stream) else ""
        if text == "(":
            round_depth += 1
        elif text == ")":
            round_depth -= 1
        elif text == "{":
            if pending and round_depth == pending[1]:
                functions.append(pending[0])
                pending = None
            else:
                functions.append(None)
        elif text == "}" and functions:
            functions.pop()
        elif kind == "name" and text == "function" and index + 1 < len(stream) and stream[index + 1][0] == "name":
            pending = (following, round_depth)
        if kind in ("str", "template") and re.search(r"<h[1-6][\s>/]", text):
            problems.append(f"{script}:{line}: a heading written as markup in a string")
        if kind == "template" and re.search(r"\$\{.*\b(?:card|cardBox|infoCard|el|make)\(", text, re.DOTALL):
            problems.append(f"{script}:{line}: a builder call inside a backquoted literal")
        if kind != "name" or following != "(" or (index and stream[index - 1][1] == "function"):
            continue
        arguments = call_arguments(stream, index + 1)
        position, trouble = title_position(text, script, stream, index, arguments)
        if trouble:
            problems.append(f"{script}:{line}: {trouble}")
        if position is None:
            continue
        written, unlisted, _joined = classify(arguments[position]) if len(arguments) > position else ([], ["<no text>"], False)
        titles.extend(written)
        inside = next((name for name in reversed(functions) if name), "<top>")
        for expression in unlisted:
            key = (script, inside, expression)
            if key not in NOT_WRITTEN:
                problems.append(f"{script}:{line}: cannot tell whether this is a title: {key}")
            elif used is not None:
                used.add(key)
    if problems:
        raise InventoryError("\n".join(problems))
    return titles


class Headings(HTMLParser):
    def __init__(self, page: str) -> None:
        super().__init__(convert_charrefs=True)
        self.page = page
        self.stack: list[tuple[str, frozenset[str], str]] = []
        self.open: dict | None = None
        self.titles: list[str] = []
        self.problems: list[str] = []
        self.used: set[tuple[str, str]] = set()

    def handle_starttag(self, tag, attrs) -> None:
        if tag in VOID:
            return
        found = dict(attrs)
        classes = frozenset((found.get("class") or "").split())
        self.stack.append((tag, classes, found.get("id") or ""))
        if self.open is None:
            hidden = any(c & {"sheet", "visually-hidden"} for _t, c, _i in self.stack)
            if (HEADING.fullmatch(tag) or "card-title" in classes) and not hidden:
                self.open = {"depth": len(self.stack), "all": [], "card": [], "ids": [found.get("id") or ""]}
        elif "card-title" in classes:
            self.open["ids"].append(found.get("id") or "")

    def handle_data(self, data) -> None:
        if self.open is None:
            return
        inner = [c for _t, c, _i in self.stack[self.open["depth"] - 1:]]
        if any("card-summary" in c for c in inner):
            return
        self.open["all"].append(data)
        if any("card-title" in c for c in inner):
            self.open["card"].append(data)

    def handle_endtag(self, tag) -> None:
        if tag in VOID or not any(t == tag for t, _c, _i in self.stack):
            return
        while self.stack.pop()[0] != tag:
            pass
        if self.open is None or len(self.stack) >= self.open["depth"]:
            return
        title = " ".join("".join(self.open["card"] or self.open["all"]).split())
        placeholder = {(self.page, name) for name in self.open["ids"]} & HTML_PLACEHOLDERS
        self.open = None
        if placeholder:
            self.used |= placeholder
        elif title:
            self.titles.append(title)
        else:
            self.problems.append(f"{self.page}.html:{self.getpos()[0]}: an empty heading; list it in HTML_PLACEHOLDERS if a script fills it with data")


def scan_html(page: str, markup: str, used: set | None = None) -> list[str]:
    parser = Headings(page)
    parser.feed(markup)
    parser.close()
    if parser.problems:
        raise InventoryError("\n".join(parser.problems))
    if used is not None:
        used |= parser.used
    return parser.titles


def inventory(templates: Path = TEMPLATES) -> list[tuple[str, str]]:
    """Every (page, title), sorted and without repeats."""
    found: set[tuple[str, str]] = set()
    problems: list[str] = []
    used: set = set()
    for path in sorted([*templates.glob("*.html"), *templates.glob("*.js")]):
        text = path.read_text(encoding="utf-8")
        try:
            titles = scan_html(path.stem, text, used) if path.suffix == ".html" else scan_js(path.name, text, used)
        except InventoryError as error:
            problems.append(str(error))
            continue
        found.update((path.stem, " ".join(title.split())) for title in titles if title not in WAITING)
    if not problems:
        problems.extend(f"a listed line matches nothing any more: {key}" for key in sorted((set(NOT_WRITTEN) | HTML_PLACEHOLDERS) - used))
    if problems:
        raise InventoryError("\n".join(problems))
    return sorted(found)


def main() -> int:
    try:
        titles = inventory()
    except InventoryError as error:
        print(error, file=sys.stderr)
        return 1
    for page, title in titles:
        print(f"{page}: {title}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
