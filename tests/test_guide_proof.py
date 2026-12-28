"""FC-40.2b: the static checks of the user documents (contract FC-40.2, decisions D1-D5 and D9a).

Every check is a pure function over ``(path, text)``, so the seeded failing inputs and the real documents share the same code.  Nothing here runs a command: ``forgecommand`` and
``forgecommand-worker`` lines are only *parsed* by their own argument parsers (``SystemExit`` trapped), and ``install.sh`` lines against a table of its options.  The sandboxed run of the blocks
is a later slice (``tests/test_guide_commands.py``).

The checks, by id
-----------------
* D1  every link in a covered document goes to a covered document (the listed ones); the shipped copy holds no unlisted document and matches the checkout.
* D2  every fence has a language word from a closed list.
* D3  a ``bash`` block that cannot be run says why, in a note directly before it, with a reason from a closed list.
* D4  a ``bash`` block is a list of simple commands; a line that runs a ForgeCommand program is exactly one simple command, and every such command parses.
* D5  placeholders are ``"<lower-case-words>"`` inside double quotes, each one in the table :data:`PLACEHOLDERS`; capitals are not a placeholder.
* D9a no document tells the reader to edit a file.

Today's documents fail many of these checks (the longer ones most).  :data:`ALLOWANCE` records each failure once; the allowance only shrinks: a new failure fails the suite, and an entry that no longer
fails must be removed.  A failure's key is ``kind:excerpt``; the same text on two lines is one entry.
"""
from __future__ import annotations

import contextlib
import html.parser
import io
import json
import os
import posixpath
import re
import shlex
import sys
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, NamedTuple

from forgecommand import cli, user_docs
from forgecommand.worker import main as worker_main
from tests._command_walk import walk

ROOT = Path(__file__).resolve().parent.parent
SHIPPED = ROOT / "src" / "forgecommand" / "docs_shipped"

# ---------------------------------------------------------------------------------------------------------- the tables
LANGUAGES_RUN = ("bash",)
LANGUAGES_SHOWN = ("text", "output", "json", "yaml", "toml", "markdown")
LANGUAGES = LANGUAGES_RUN + LANGUAGES_SHOWN

NOT_RUN_PREFIX = "Not run by the tests:"
NOT_RUN_REASONS = tuple(user_docs.NOT_TESTED_REASONS.values())     # one table, in user_docs: the fence marker not-tested=<slug> names a key of it
# Programs a sandbox with no network, no services and no administrator rights cannot run.  A block that starts a command with one of them needs a D3 note (the static floor; the run test decides the rest).
UNRUNNABLE_PROGRAMS = frozenset({"sudo", "apt", "apt-get", "dnf", "yum", "systemctl", "loginctl", "journalctl", "docker", "podman", "kubectl", "helm", "kind", "ssh", "scp", "install.sh"})

PRODUCTS = ("forgecommand", "forgecommand-worker", "install.sh")
BANNED_WORDS = ("eval", "env", "command", "xargs", "exec")

# One table of placeholders with the scratch value each gets before a command is parsed (D5).  An unknown placeholder fails; add the name here, with a harmless value, when a guide needs a new one.
PLACEHOLDERS = {
    "digest": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "path-to-bundle": "scratch-bundle",
    "path-to-new-bundle": "scratch-new-bundle",
    "new-digest": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "path-to-backup": "scratch-backup",
    "path-to-file": "scratch-file",
    "project-id": "example/project",
    "template-id": "pt-0123456789abcdef",
    "expiry-date": "2030-01-31",
    "risk-level": "LOW",
    "repository-id": "example/project",
    "path-to-checkout": "/scratch/checkout",
    "repository-address": "https://github.com/example/project.git",
    "checkout-name": "project",
    "machine-id": "example-machine",
    "account-id": "example-account",
    "fleet-id": "example-fleet",
    "endpoint-id": "example-endpoint",
    "job-id": "example-job",                               # the requalification job `agent-tool qualify` prints (manual block only)
    "service-name": "example.service",
    "account-name": "example-account",
    "token-id": "tok-example",
    "your-name": "example-actor",
    "reason": "example reason",
    "host": "host.example.test",
    "address": "192.0.2.10:9443",
    "container-name": "example-container",
    "profile-id": "example-profile",
    "adapter-id": "example-adapter",
    "image-name": "forgecommand:example",
    "namespace-name": "example-namespace",
    "image-repository": "example.test/image",
    "image-tag": "example",
    "plan-digest": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "path-to-agent-program": "scratch-agent",
    "model-name": "example-model",
    "server-ip": "192.0.2.20",
    "backup-name": "scratch-backup-folder",
    "volume-name": "example-state-volume",
    "secret-name": "example-secret",
    "old-volume-name": "example-old-volume",
    "folder-on-host": "scratch-folder",
    "dashboard-address": "https://forge.example.test",
    "listener-secret-name": "scratch-listener-secret",
    "secret-directory": "/scratch/controller-root/.runtime/state/oidc",   # what `sign-in oidc show` prints for the scratch controller
    "path-to-secret-file": "scratch-secret",
    "path-to-ca-file": "scratch-ca.pem",
    "provider-address": "https://id.example.test/",
    "client-id": "example-client",
    "admin-group": "example-admins",
    "operator-group": "example-operators",
    "button-label": "Example ID",
    "service-address": "http://0x7f000001:17591/api",     # the fixture's loopback assessment service (docs/guides/security-assessments.md); a key cannot be bound to an address, and the sandbox resolves no name,
    "task-id": "guide-change",                             # the task the assessment-step fixture builds (tests/guide_assessment_step.py)
    "service-host": "0x7f000001",                          # so the host is the hexadecimal spelling of 127.0.0.1, which the resolver reads as an address without a lookup
    "version": "example-version",
    "plan-id": "scratch-plan",
}
# Upper-case words that are real values, not placeholders (empty on purpose: a real one goes here with its reason).
UPPERCASE_LITERALS: dict[str, str] = {}
# D9a: an exception is only for reading a file, never writing one.  Each entry is (document path, failure key) -> the reason.
D9A_EXCEPTIONS: dict[tuple[str, str], str] = {}

# install.sh, from ``./install.sh --help``: option -> takes a value.  ``--`` passes the rest to the setup wizard.  A test checks this table against the real help text.
INSTALL_OPTIONS = {"--bundle": True, "--expected-sha256": True, "--no-expected-sha256": False, "--worker": False, "--kubernetes": False, "-h": False, "--help": False}
INSTALL_HELP = ("-h", "--help")
INSTALL_REQUIRES = {"--expected-sha256": "--bundle", "--no-expected-sha256": "--bundle"}
INSTALL_EXCLUSIVE = (("--worker", "--kubernetes"), ("--expected-sha256", "--no-expected-sha256"))
# SEC-07: a bundle install names its digest, or says on purpose that it has none.
INSTALL_BUNDLE_NEEDS_ONE = ("--expected-sha256", "--no-expected-sha256")
INSTALL_NO_DASHDASH = ("--worker", "--kubernetes")

# ---------------------------------------------------------------------------------------------------------- findings
class Failure(NamedTuple):
    path: str
    check: str
    line: int
    key: str
    message: str


def _excerpt(text: str, size: int = 60) -> str:
    return " ".join(text.split())[:size]


def _fail(path: str, line: int, check: str, kind: str, detail: str, what: str, todo: str) -> Failure:
    return Failure(path, check, line, f"{kind}:{_excerpt(detail)}", f"{path} line {line} ({check}): {what} Fix: {todo}")


# ---------------------------------------------------------------------------------------------------------- reading a document
class CodeBlock(NamedTuple):
    line: int            # the line of the opening fence (1-based; 0 when it cannot be told)
    language: str
    text: str
    before: dict[str, Any] | None   # the block directly before it in the same section
    not_tested: str | None = None   # the slug of the fence marker not-tested=<slug>, when the block has one


_FENCE_OPEN = re.compile(r"^```[ \t]*[A-Za-z0-9_+.-]{0,30}(?:[ \t]+not-tested=[A-Za-z0-9_-]{1,40})?[ \t]*$")


def _fence_lines(text: str, nested: bool = True) -> list[int]:
    lines, found, i = text.splitlines(), [], 0
    while i < len(lines):
        pad = lines[i][:len(lines[i]) - len(lines[i].lstrip(" "))] if nested else ""
        if _FENCE_OPEN.match(lines[i].rstrip()[len(pad):]):
            end = next((j for j in range(i + 1, len(lines)) if lines[j].rstrip() == pad + "```"), -1)
            if end >= 0:
                found.append(i + 1)
                i = end
        i += 1
    return found


def read_blocks(path: str, text: str, covered: dict[str, str]) -> tuple[list[CodeBlock], list[dict[str, Any]], list[dict[str, Any]]]:
    """(code blocks in order, every note block, the reader's findings) of a document, through ``user_docs.parse_text``."""
    document, findings = user_docs.parse_text(path, text, covered)
    assert document is not None
    starts = _fence_lines(text)
    blocks: list[CodeBlock] = []
    notes: list[dict[str, Any]] = []

    def walk(run: list[dict[str, Any]]) -> None:
        for index, block in enumerate(run):
            if block["type"] == "note":
                notes.append({**block, "next": run[index + 1] if index + 1 < len(run) else None})
            if block["type"] == "code":
                number = starts[len(blocks)] if len(blocks) < len(starts) else 0
                blocks.append(CodeBlock(number, block["language"], block["text"], run[index - 1] if index else None, block.get("not_tested")))
            for children in block.get("item_blocks", []):
                walk(children)

    for section in document["sections"]:
        walk(section["blocks"])
    return blocks, notes, findings


# ---------------------------------------------------------------------------------------------------------- D1
def check_links(path: str, findings: list[dict[str, Any]]) -> list[Failure]:
    out = []
    for finding in findings:
        if finding["rule"] == user_docs.RULE_LINK_FILE:
            target = re.match(r"The link to (\S+) points", finding["message"])
            out.append(_fail(path, finding["line"], "D1", "link", target.group(1) if target else finding["message"],
                             "A link goes to a file that is not one of the covered user documents.", "link to a document listed in docs/USER-DOCS.txt, or remove the link."))
    return out


def check_shipped(listed: dict[str, str], shipped: dict[str, str]) -> list[Failure]:
    """``listed`` and ``shipped`` map repository-relative paths to text (the shipped copy keyed by the path it stands for)."""
    out = []
    for path in sorted(shipped):
        if path not in listed:
            out.append(_fail(path, 1, "D1", "unlisted-shipped", path, "A document in the shipped copy is not listed in docs/USER-DOCS.txt, so nothing checks it.", "list it, or remove it from the shipped copy."))
        elif shipped[path] != listed[path]:
            out.append(_fail(path, 1, "D1", "shipped-differs", path, "The shipped copy of this document differs from the document in the repository, so the checks read the wrong text.", "refresh the shipped copy."))
    return out


# ---------------------------------------------------------------------------------------------------------- D2
def check_fences(path: str, blocks: list[CodeBlock]) -> list[Failure]:
    out = []
    for block in blocks:
        first = block.text.split("\n", 1)[0]
        if block.language == "":
            out.append(_fail(path, block.line, "D2", "unlabelled", first, "A code fence has no language word.", "start the fence with ```bash for a command to run, or ```text to show text."))
        elif block.language not in LANGUAGES:
            out.append(_fail(path, block.line, "D2", f"unknown-language-{block.language}", first, f"A code fence uses the language word {block.language}, which is not one of {', '.join(LANGUAGES)}.",
                             "use bash for a command to run, or one of the shown-only words."))
    return out


# ---------------------------------------------------------------------------------------------------------- reading one shell line
class Scan(NamedTuple):
    events: list[tuple[str, str]]     # (kind, detail) for each shell feature outside single quotes
    holders: list[tuple[str, str]]    # (text, where) for each <word> placeholder: where is bare, single or double


_STRICT_PLACEHOLDER = re.compile(r"<([a-z][a-z0-9]*(?:-[a-z0-9]+)*)>")
_LOOSE_PLACEHOLDER = re.compile(r"<([A-Za-z][A-Za-z0-9_.-]*)>")
_NAMES_PRODUCT = re.compile(r"(?<![\w-])(forgecommand-worker|forgecommand|install\.sh)(?![\w/-])(?!\.\w)")
_FUNCTION = re.compile(r"^\s*(?:function\s+[\w-]+|[\w-]+\s*\(\s*\))")
_ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)
_UPPER_WORD = re.compile(r"^[A-Z][A-Z0-9_]*(?:-[A-Z0-9_]+)*$")


def scan_line(line: str) -> Scan:
    """The shell features of one logical line, with quotes understood (``'...'`` hides everything; ``"..."`` hides all but ``$`` and a backtick)."""
    events: list[tuple[str, str]] = []
    holders: list[tuple[str, str]] = []
    state, i, n = "", 0, len(line)
    while i < n:
        c = line[i]
        if state == "'":
            if c == "'":
                state = ""
            else:
                found = _LOOSE_PLACEHOLDER.match(line, i)
                if found:
                    holders.append((found.group(0), "single"))
                    i = found.end()
                    continue
            i += 1
            continue
        if state == '"':
            if c == "\\" and i + 1 < n and line[i + 1] in '"\\$`':
                i += 2
                continue
            if c == '"':
                state = ""
            elif c == "<":
                found = _LOOSE_PLACEHOLDER.match(line, i)
                if found:
                    holders.append((found.group(0), "double"))
                    i = found.end()
                    continue
            elif c in "$`":
                i = _dollar(line, i, events)
                continue
            i += 1
            continue
        if c == "\\":
            i += 2
            continue
        if c in "'\"":
            state = c
            i += 1
            continue
        if c == "#" and (i == 0 or line[i - 1].isspace()):
            break
        if c in "$`":
            i = _dollar(line, i, events)
            continue
        if c == "|":
            double = line.startswith("||", i)
            events.append(("or" if double else "pipe", line[i:i + 2 if double else i + 1]))
            i += 2 if double else 1
            continue
        if c == "&":
            if line.startswith("&&", i):
                events.append(("and", "&&"))
                i += 2
            elif line.startswith("&>", i):
                i = _redirect(line, i, events)
            else:
                events.append(("background", "&"))
                i += 1
            continue
        if c == ";":
            events.append(("semicolon", ";"))
            i += 1
            continue
        if c in "()":
            events.append(("parenthesis", c))
            i += 1
            continue
        if c in "<>":
            found = _LOOSE_PLACEHOLDER.match(line, i) if c == "<" else None
            if found:
                holders.append((found.group(0), "bare"))
                i = found.end()
                continue
            i = _redirect(line, i, events)
            continue
        i += 1
    if state:
        events.append(("unbalanced-quote", state))
    return Scan(events, holders)


def _dollar(line: str, i: int, events: list[tuple[str, str]]) -> int:
    if line[i] == "`":
        events.append(("backtick", "`"))
        return i + 1
    nxt = line[i + 1] if i + 1 < len(line) else ""
    if not nxt:
        return i + 1
    if nxt == "(":
        events.append(("substitution", "$("))
        return i + 2
    if nxt in ("'", '"'):
        events.append(("dollar-quote", "$" + nxt))
        return i + 1
    if nxt == "{" or nxt.isalnum() or nxt in "_?@*#!$-":
        match = re.match(r"\$(?:\{[^}]*\}?|[A-Za-z0-9_]+|[?@*#!$-])", line[i:])
        events.append(("variable", match.group(0) if match else "$"))
        return i + (len(match.group(0)) if match else 1)
    return i + 1


def _redirect(line: str, i: int, events: list[tuple[str, str]]) -> int:
    j = i
    while j < len(line) and line[j] in "&<>":
        j += 1
    operator = line[i:j]
    if j < len(line) and line[j] == "|":
        j += 1
    if j < len(line) and line[j] == "(":
        events.append(("process-substitution", operator + "("))
        return j + 1
    k = j
    while k < len(line) and line[k] == " ":
        k += 1
    end = k
    while end < len(line) and line[end] not in " \t<>|&;()":
        end += 1
    target = line[k:end]
    if operator.endswith("&") and operator != "&>" and re.fullmatch(r"\d+|-", target):
        events.append(("redirect-out" if ">" in operator else "redirect-in", "&" + target))      # 2>&1: a copy of a descriptor, writes no file
    else:
        events.append(("redirect-out" if ">" in operator else "redirect-in", target))
    return max(end, j)


_HEREDOC = re.compile(r"(?<!<)<<(-?)\s*(?:'([A-Za-z_]\w*)'|\"([A-Za-z_]\w*)\"|\\([A-Za-z_]\w*)|([A-Za-z_]\w*))")


def is_manifest_heredoc(line: str) -> bool:
    """Whether the line is ``kubectl apply|create -f -`` (``--filename -``, with any ``-n``/``--namespace`` value) and nothing else: the only program whose heredoc body is data."""
    tokens = tokenize(_HEREDOC.sub("", line, count=1))
    if not tokens or posixpath.basename(tokens[0]) != "kubectl" or any(t in _OPERATORS for t in tokens):
        return False
    plain = _positionals(tokens, 1, len(tokens), _KUBECTL_VALUE_OPTIONS - {"-f", "--filename"})
    if not plain or tokens[plain[0]] not in ("apply", "create"):
        return False
    stdin = any(t in ("-f", "--filename") and i + 1 < len(tokens) and tokens[i + 1] == "-" for i, t in enumerate(tokens)) or any(t in ("--filename=-",) for t in tokens)
    return stdin


def logical_units(text: str) -> list[tuple[int, str, str]]:
    """(0-based offset of the first physical line, the line, kind) with each ``\\`` continuation joined first.

    kind is ``command`` for a command line, ``body`` for a line of a quoted heredoc (``<<'EOF'``) that starts on a line that is not a product line (data, not commands, and not joined across ``\\``),
    and ``heredoc-unquoted`` for a line that opens an unquoted heredoc (its body is then read as ordinary command lines, so it fails)."""
    out: list[tuple[int, str, str]] = []
    current: str | None = None
    start = 0
    ending: tuple[str, bool] | None = None          # (delimiter, tabs stripped) while inside a quoted heredoc body
    for number, raw in enumerate(text.split("\n")):
        if ending is not None:
            if (raw.lstrip("\t") if ending[1] else raw) != ending[0]:
                out.append((number, raw, "body"))
                continue
            out.append((number, raw, "body"))            # the delimiter line
            ending = None
            continue
        if current is None:
            start, current = number, ""
        trailing = len(raw) - len(raw.rstrip("\\"))
        if trailing % 2 == 1:
            current += raw[:-1]
            continue
        line = current + raw
        kind = "command"
        found = _HEREDOC.search(line)
        if found:
            if not (found.group(2) or found.group(3) or found.group(4)):
                kind = "heredoc-unquoted"
            elif is_manifest_heredoc(line):
                ending = (found.group(2) or found.group(3) or found.group(4), bool(found.group(1)))
            else:
                kind = "heredoc-not-data"            # a program reads this body, so its lines are read as commands
        out.append((start, line, kind))
        current = None
    if current is not None:
        out.append((start, current, "command"))
    return out


def logical_lines(text: str) -> list[tuple[int, str]]:
    """(0-based offset of the first physical line, the line) of each command line; the body of a quoted heredoc is data and is left out."""
    return [(offset, line) for offset, line, kind in logical_units(text) if kind != "body"]


def tokenize(line: str) -> list[str] | None:
    try:
        return shlex.split(line, comments=True, posix=True)
    except ValueError:
        return None


# ---------------------------------------------------------------------------------------------------------- D3
def needs_note(text: str) -> bool:
    """Whether the block starts a command with a program the sandbox cannot run (or uses ``sudo``)."""
    for _offset, line in logical_lines(text):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for segment in re.split(r"\|\||&&|[|;&]", stripped):
            words = [w for w in segment.split() if not _ASSIGNMENT.match(w)]
            if words and words[0] == "sudo":
                return True
            if words and posixpath.basename(words[0]) in UNRUNNABLE_PROGRAMS:
                return True
    return False


def not_run_reason(note_text: str) -> tuple[bool, bool]:
    """(the note starts with the prefix, its reason is in the closed list)."""
    if not note_text.startswith(NOT_RUN_PREFIX):
        return False, False
    reason = note_text[len(NOT_RUN_PREFIX):].strip()
    reason = reason[:-1] if reason.endswith(".") else reason
    return True, reason in NOT_RUN_REASONS


def check_notes(path: str, blocks: list[CodeBlock], notes: list[dict[str, Any]]) -> tuple[list[Failure], set[int]]:
    """The D3 failures, and the lines of the blocks that carry a reason (the fence marker)."""
    out: list[Failure] = []
    noted: set[int] = set()
    for block in blocks:
        before = block.before
        has_prefix = not_run_reason(before["text"])[0] if before and before["type"] == "note" else False
        if block.language == "bash" and block.not_tested is not None:
            noted.add(block.line)
        if has_prefix and block.language == "bash":
            out.append(_fail(path, block.line, "D3", "old-note", before["text"], "The note before a command block gives the reason in the old form.",
                             "delete the note and put the reason in the fence: ```bash not-tested=<reason>, with one of: " + ", ".join(user_docs.NOT_TESTED_REASONS) + "."))
            continue
        if block.language == "bash" and block.not_tested is not None:
            continue
        if block.language == "bash" and needs_note(block.text):
            out.append(_fail(path, block.line, "D3", "missing-note", block.text.split("\n", 1)[0], "A command block uses a program the tests cannot run, and has no note saying so.",
                             f"put a note directly before it that starts `{NOT_RUN_PREFIX}` followed by one reason from the list."))
    for note in notes:
        if note["text"].startswith(NOT_RUN_PREFIX) and not (note["next"] and note["next"]["type"] == "code" and note["next"]["language"] == "bash"):
            out.append(_fail(path, 0, "D3", "stray-note", note["text"], "A not-run note is not directly before a command block.", "move it to directly before the block it explains, or remove it."))
    return out, noted


# ---------------------------------------------------------------------------------------------------------- D4 / D5
_PARSERS: dict[str, Any] = {}


def parse_command(program: str, args: list[str]) -> str | None:
    """None when the product's own parser accepts ``args``; otherwise its plain complaint.  Nothing is executed: only ``parse_args`` runs."""
    if program not in _PARSERS:
        _PARSERS[program] = cli.build_parser() if program == "forgecommand" else worker_main.build_parser()
    err = io.StringIO()
    code: Any = 0
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
        try:
            _PARSERS[program].parse_args(args)
        except SystemExit as stop:
            code = stop.code
    if code in (0, None):
        return None
    lines = [part for part in err.getvalue().splitlines() if part.strip()]
    return lines[-1] if lines else f"the parser stopped with status {code}"


def check_install_args(args: list[str]) -> tuple[str | None, list[str] | None]:
    """(the first problem with an ``install.sh`` command, the wizard's arguments after ``--`` or None).  The rules are the table at the top of this module."""
    seen: set[str] = set()
    rest: list[str] | None = None
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            rest = args[i + 1:]
            break
        if arg not in INSTALL_OPTIONS:
            return f"install.sh has no option {arg}", None
        if arg in INSTALL_HELP:
            return None, None
        if INSTALL_OPTIONS[arg]:
            if i + 1 >= len(args):
                return f"{arg} needs a value and none follows", None
            if args[i + 1].startswith("-"):
                return f"{arg} needs a value, but {args[i + 1]} looks like an option", None
            i += 1
        seen.add(arg)
        i += 1
    for option, needed in INSTALL_REQUIRES.items():
        if option in seen and needed not in seen:
            return f"{option} only works together with {needed}", None
    for first, second in INSTALL_EXCLUSIVE:
        if first in seen and second in seen:
            return f"{first} and {second} cannot be used together", None
    if "--bundle" in seen and not seen.intersection(INSTALL_BUNDLE_NEEDS_ONE):
        return "--bundle needs --expected-sha256 or --no-expected-sha256", None
    if rest is not None:
        for option in INSTALL_NO_DASHDASH:
            if option in seen:
                return f"{option} cannot be followed by `--` and wizard options", None
    return None, rest


def substitute(token: str) -> str | None:
    """The token with each ``<name>`` replaced by its scratch value, or None when a name is not in the table."""
    unknown = False

    def swap(found: re.Match[str]) -> str:
        nonlocal unknown
        if found.group(1) in PLACEHOLDERS:
            return PLACEHOLDERS[found.group(1)]
        unknown = True
        return found.group(0)

    done = _LOOSE_PLACEHOLDER.sub(swap, token)
    return None if unknown else done


_EVENT_WORDS = {
    "pipe": ("a pipe (|)", "run one command per line"), "and": ("&&", "put each command on its own line"), "or": ("||", "put each command on its own line"),
    "semicolon": ("a semicolon (;)", "put each command on its own line"), "background": ("a background marker (&)", "run one command per line"),
    "substitution": ("a command substitution ($(...))", "write the value out, or use a placeholder in double quotes"),
    "backtick": ("a backtick command substitution", "write the value out, or use a placeholder in double quotes"),
    "variable": ("a shell variable", "write the value out, or use a placeholder in double quotes"), "dollar-quote": ("a $'...' or $\"...\" string", "use a plain quoted string"),
    "redirect-out": ("a redirection that writes (>)", "use the command's own option to name an output, or show the output as text"), "redirect-in": ("a redirection that reads (<)", "use the command's own option to name an input"),
    "process-substitution": ("a process substitution", "run one command per line"), "parenthesis": ("a parenthesis", "write one plain command"),
    "unbalanced-quote": ("a quote that is never closed", "close the quote"),
}


# D4 amendment (40.2e1): a product name is an indirect call only in a program position (argv[0], after sudo/env/xargs/exec/command/nohup/time/timeout, inside bash -c).
# The names the product really ships are allowed in these argument positions of a container or cluster tool, and nowhere else; anything not matched here still fails.
_OPERATORS = frozenset({"|", "||", "&&", ";", "&"})
_DOCKER_VALUE_OPTIONS = frozenset({
    "-v", "--volume", "-e", "--env", "-p", "--publish", "--name", "--network", "--net", "-u", "--user", "-w", "--workdir", "--entrypoint", "--tmpfs", "--mount", "--restart",
    "-m", "--memory", "--cpus", "--cap-add", "--cap-drop", "--security-opt", "--pids-limit", "--env-file", "--label", "-l", "--add-host", "-h", "--hostname", "--pull",
    "--platform", "--ulimit", "--log-driver", "--log-opt", "--device", "--dns", "--group-add", "--ipc", "--pid", "--stop-signal", "--stop-timeout", "--memory-swap", "--shm-size", "--cidfile",
})
_DOCKER_IMAGE_SHAPE = re.compile(r"(?:[\w.-]+(?::\d+)?/)*forgecommand(?::[\w.-]+)?")
_COMPOSE_VALUE_OPTIONS = frozenset({"-f", "--file", "-p", "--project-name", "--project-directory", "--env-file", "--profile", "--ansi", "--parallelism"})
_COMPOSE_SUBCOMMAND_VALUE_OPTIONS = frozenset({"-n", "--tail", "-e", "--env", "-u", "--user", "-w", "--workdir", "--index", "--since", "--until", "-t", "--timeout", "--scale"})
_COMPOSE_CP_SIDE = re.compile(r"forgecommand:/var/lib/forgecommand/(?!.*(?:^|/)\.\.(?:/|$))\S+")
_COMPOSE_SERVICE_COMMANDS = frozenset({"up", "logs", "restart", "stop", "start", "ps"})        # every positional is a service name
_HELM_VALUE_OPTIONS = frozenset({"-n", "--namespace", "-f", "--values", "--set", "--set-string", "--set-file", "--set-json", "--timeout", "--version", "--kubeconfig", "--kube-context", "--description", "--repo", "--post-renderer"})
_HELM_COMMANDS = {"install": 2, "upgrade": 2, "template": 2, "uninstall": 1, "status": 1}  # the number of leading positionals that are release then chart
_HELM_NAMES = frozenset({"forgecommand", "./deploy/helm/forgecommand"})
_KUBECTL_VALUE_OPTIONS = frozenset({"-n", "--namespace", "-c", "--container", "-o", "--output", "-l", "--selector", "--tail", "--since", "--context", "--kubeconfig", "-f", "--filename", "-s", "--server", "--field-selector",
                                  "--replicas", "--for", "--timeout", "--image", "--image-pull-policy", "--restart", "--override-type", "--overrides"})
_KUBECTL_NAME = re.compile(r"(?:[a-z]+/)?forgecommand(?:-\d+)?")


def _positionals(words: list[str], start: int, end: int, value_options: frozenset[str]) -> list[int]:
    """Indexes of the plain arguments in ``words[start:end]``, skipping options and the values of the options in ``value_options``; stops at ``--``."""
    found: list[int] = []
    i = start
    while i < end:
        word = words[i]
        if word == "--":
            break
        if word.startswith("-") and len(word) > 1:
            i += 2 if word in value_options else 1
            continue
        found.append(i)
        i += 1
    return found


def allowed_product_names(words: list[str], head: int) -> set[int]:
    """Indexes of tokens that name a shipped product object in an allowlisted argument position of docker/podman, helm, docker compose, or kubectl.  Never a program position."""
    if len(words) <= head + 1:
        return set()
    end = next((i for i in range(head, len(words)) if words[i] in _OPERATORS), len(words))
    program, allowed = posixpath.basename(words[head]), set()
    if program in ("docker", "podman", "docker-compose", "podman-compose"):
        rest = head + 1
        compose = program.endswith("-compose")
        if not compose and words[rest] == "compose":
            compose, rest = True, rest + 1
        if compose:
            plain = _positionals(words, rest, end, _COMPOSE_VALUE_OPTIONS)
            if plain and words[plain[0]] == "cp":       # FC-40.2k2a: `docker compose cp` names the service only as the container side of a copy, and only inside the state volume
                return {i for i in plain[1:3] if _COMPOSE_CP_SIDE.fullmatch(words[i])}
            if not plain or words[plain[0]] not in _COMPOSE_SERVICE_COMMANDS | {"exec", "run"}:
                return allowed
            sub = plain[0]
            plain = _positionals(words, sub + 1, end, _COMPOSE_SUBCOMMAND_VALUE_OPTIONS)
            if words[sub] in ("exec", "run"):
                plain = plain[:1]
            return {i for i in plain if words[i] == "forgecommand"}
        plain = _positionals(words, rest, end, _DOCKER_VALUE_OPTIONS)
        if not plain:
            return allowed
        sub = words[plain[0]]
        if sub in ("run", "create"):
            args = _positionals(words, plain[0] + 1, end, _DOCKER_VALUE_OPTIONS)
            if args and _DOCKER_IMAGE_SHAPE.fullmatch(words[args[0]]):
                allowed.add(args[0])                                              # the image; whatever follows is the container's command
            for i in range(plain[0] + 1, end - 1):
                if words[i] == "--name" and words[i + 1] == "forgecommand":
                    allowed.add(i + 1)
        elif sub == "build":
            for i in range(plain[0] + 1, end):
                value = words[i + 1] if words[i] in ("-t", "--tag") and i + 1 < end else words[i].split("=", 1)[1] if words[i].startswith("--tag=") else ""
                if value and _DOCKER_IMAGE_SHAPE.fullmatch(value):
                    allowed.add(i + 1 if not words[i].startswith("--tag=") else i)
        elif sub in ("pull", "push", "tag", "save", "image"):
            allowed.update(i for i in range(plain[0] + 1, end) if _DOCKER_IMAGE_SHAPE.fullmatch(words[i]) and not words[i].startswith("-"))
    elif program == "helm":
        plain = _positionals(words, head + 1, end, _HELM_VALUE_OPTIONS)
        if plain and words[plain[0]] in _HELM_COMMANDS:
            allowed.update(i for i in plain[1:1 + _HELM_COMMANDS[words[plain[0]]]] if words[i] in _HELM_NAMES)
    elif program == "kubectl":
        plain = _positionals(words, head + 1, end, _KUBECTL_VALUE_OPTIONS)
        if plain and words[plain[0]] in ("exec", "logs", "get", "describe", "scale", "wait"):
            allowed.update(i for i in plain[1:] if _KUBECTL_NAME.fullmatch(words[i]))
        elif len(plain) > 1 and words[plain[0]] == "rollout" and words[plain[1]] == "status":
            allowed.update(i for i in plain[2:] if _KUBECTL_NAME.fullmatch(words[i]))
        elif plain and words[plain[0]] == "run":
            index, value = _kubectl_overrides(words, head + 1, end)
            if index is not None and not _overrides_problems(value):
                allowed.add(index)
    return allowed


_MOUNT_PATH = "/var/lib/forgecommand"


def _kubectl_overrides(words: list[str], start: int, end: int) -> tuple[int | None, str]:
    """(index of the token that carries the value of ``--overrides``, the value) before any ``--``; (None, "") when there is none."""
    for i in range(start, end):
        if words[i] == "--":
            break
        if words[i] == "--overrides" and i + 1 < end:
            return i + 1, words[i + 1]
        if words[i].startswith("--overrides="):
            return i, words[i].split("=", 1)[1]
    return None, ""


def _overrides_problems(value: str) -> list[str]:
    """Why a ``kubectl run --overrides`` value is not allowed: not JSON, a ``command`` or ``args`` key at any depth, or the product named other than as a ``mountPath`` of exactly ``/var/lib/forgecommand``."""
    try:
        data = json.loads(value)
    except ValueError:
        return ["the --overrides value is not JSON"]
    problems: list[str] = []

    def walk(node: Any, key: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if k in ("command", "args"):
                    problems.append(f"the --overrides value sets `{k}`, which would run another program in the pod")
                if _NAMES_PRODUCT.search(k):
                    problems.append("the --overrides value names the product in a key")
                walk(v, k)
        elif isinstance(node, list):
            for item in node:
                walk(item, key)
        elif isinstance(node, str) and _NAMES_PRODUCT.search(node) and not (key == "mountPath" and node == _MOUNT_PATH):
            problems.append(f"the --overrides value names the product other than as a mountPath of {_MOUNT_PATH}")

    walk(data, "")
    return problems


def kubectl_run_problems(words: list[str], head: int) -> list[tuple[str, str]]:
    """(key, plain problem) for a ``kubectl run`` line: a bad ``--overrides`` value, or product-image arguments after ``--`` (without ``--command``) that the product's parser refuses."""
    end = next((i for i in range(head, len(words)) if words[i] in _OPERATORS), len(words))
    if posixpath.basename(words[head]) != "kubectl":
        return []
    plain = _positionals(words, head + 1, end, _KUBECTL_VALUE_OPTIONS)
    if not plain or words[plain[0]] != "run":
        return []
    out = [("kubectl-overrides", p) for p in _overrides_problems(_kubectl_overrides(words, head + 1, end)[1])] if _kubectl_overrides(words, head + 1, end)[0] is not None else []
    dash = next((i for i in range(head + 1, end) if words[i] == "--"), None)
    if dash is not None and "--command" not in words[head + 1:dash]:
        args = [substitute(t) or t for t in words[dash + 1:end]]       # an unknown placeholder is a D5 failure; its raw text still goes to the parser
        problem = parse_command("forgecommand", ["--root", _MOUNT_PATH, *args])
        if problem:
            out.append(("kubectl-run-arguments", f"the image's arguments after `--` are refused by forgecommand: {problem}"))
    return out



def is_product_line(line: str) -> bool:
    """Whether the line runs a ForgeCommand program or names one anywhere outside an allowed argument position (or cannot be tokenised and names one)."""
    tokens = tokenize(line)
    words = tokens or []
    head = 1 if words and words[0] == "sudo" else 0
    head_product = len(words) > head and posixpath.basename(words[head]) in PRODUCTS
    permitted = allowed_product_names(words, head)
    elsewhere = [t for i, t in enumerate(words) if not (i == head and head_product) and i not in permitted and _NAMES_PRODUCT.search(t)]
    return head_product or bool(elsewhere) or (tokens is None and bool(_NAMES_PRODUCT.search(line)))


def check_bash(path: str, first_line: int, text: str, has_note: bool) -> list[Failure]:
    """D4 and D5 over the lines of one ``bash`` block.  ``first_line`` is the line of its first command line; ``has_note`` is a valid D3 note (allows ``sudo``)."""
    out: list[Failure] = []
    for offset, line, kind in logical_units(text):
        stripped = line.strip()
        if kind == "body" or not stripped or stripped.startswith("#"):
            continue                       # a quoted heredoc body is data; D9a still reads it (its lines are units there)
        number = first_line + offset
        if kind == "heredoc-not-data":
            out.append(_fail(path, number, "D4", "heredoc-not-data", line, "A heredoc feeds a program other than `kubectl apply -f -` or `kubectl create -f -`, so its body would run as commands or be read by that program.",
                             "write each command on its own line, or apply a manifest with kubectl apply -f - <<'EOF'."))
        if kind == "heredoc-unquoted":
            out.append(_fail(path, number, "D4", "heredoc-unquoted", line, "A heredoc is not quoted, so the shell would expand its body.", "quote the delimiter: <<'EOF'."))
        scan = scan_line(line)
        tokens = tokenize(line)
        words = tokens or []
        head = 1 if words and words[0] == "sudo" else 0
        if "sudo" in words and not has_note:
            out.append(_fail(path, number, "D4", "sudo-in-run-block", line, "A command uses sudo in a block the tests would run.",
                             "mark the block's fence: ```bash not-tested=needs-admin."))
        program = posixpath.basename(words[head]) if len(words) > head else ""
        product_head = program in PRODUCTS
        permitted = allowed_product_names(words, head)
        elsewhere = [t for i, t in enumerate(words) if not (i == head and product_head) and i not in permitted and _NAMES_PRODUCT.search(t)]
        product_line = product_head or bool(elsewhere) or (tokens is None and bool(_NAMES_PRODUCT.search(line)))
        if _FUNCTION.match(line):
            out.append(_fail(path, number, "D4", "function-definition", line, "A command block defines a shell function.", "write each command out in full."))
        if elsewhere:
            out.append(_fail(path, number, "D4", "product-name-elsewhere", line, "A ForgeCommand program is named somewhere other than at the start of the command, so it cannot be checked.",
                             "run it directly as the first word of its own line."))
        if words and not product_head and not _ASSIGNMENT.match(words[head]) and ("$" in words[head] or "`" in words[head]):
            out.append(_fail(path, number, "D4", "dynamic-command", line, "The command word is built by the shell, so it cannot be checked.", "write the program name out."))
        if product_line:
            for kind, detail in scan.events:
                what, todo = _EVENT_WORDS[kind]
                out.append(_fail(path, number, "D4", kind, line, f"A ForgeCommand command line contains {what}; such a line must be exactly one plain command.", f"{todo}."))
            for word in BANNED_WORDS:
                if word in words:
                    out.append(_fail(path, number, "D4", f"banned-word-{word}", line, f"A ForgeCommand command line uses `{word}`, which runs another command indirectly.", "run the program directly."))
        for name, where in scan.holders:
            shape = _STRICT_PLACEHOLDER.fullmatch(name)
            if not shape:
                out.append(_fail(path, number, "D5", "bad-shape", name, f"The placeholder {name} is not written as lower-case words joined by hyphens.", "write it like <path-to-bundle>."))
            elif shape.group(1) not in PLACEHOLDERS:
                out.append(_fail(path, number, "D5", "unknown-placeholder", name, f"The placeholder {name} is not in the table of placeholders the tests know.", "use a known placeholder, or add this one to PLACEHOLDERS with a scratch value."))
            if where != "double":
                out.append(_fail(path, number, "D5", "unquoted-placeholder" if where == "bare" else "single-quoted-placeholder", name,
                                 f"The placeholder {name} is {'not in quotes' if where == 'bare' else 'in single quotes'}; a placeholder must sit inside double quotes.", f'write "{name}".'))
        for index, token in enumerate(words):
            if index <= head or token.startswith("$") or any(c.isspace() for c in token):
                continue
            assign = _ASSIGNMENT.match(token)
            for part in re.split(r"[:=/,.@]", assign.group(2) if assign else token):
                if len(part) >= 2 and _UPPER_WORD.match(part) and part not in UPPERCASE_LITERALS:
                    out.append(_fail(path, number, "D5", "capital-placeholder", part, f"{part} is written in capitals, which reads as a placeholder; a placeholder is lower-case words in angle brackets.", f'write it as "<{part.lower().replace("_", "-")}>".'))
                    break
        for key, why in kubectl_run_problems(words, head) if words and len(words) > head else []:
            out.append(_fail(path, number, "D4", key, line, f"{why}.", "use only the allowed kubectl run forms, or run the program directly."))
        if product_head and not any(f.line == number and f.check == "D4" and f.key.split(":", 1)[0] != "sudo-in-run-block" for f in out):
            problem = parse_product_line(program, words, head, tokens)
            if problem:
                out.append(_fail(path, number, "D4", "parse", line, problem, "correct the command so ForgeCommand accepts it."))
    return out


def parse_product_line(program: str, words: list[str], head: int, tokens: list[str] | None) -> str | None:
    if tokens is None:
        return None
    args = [substitute(t) for t in words[head + 1:]]
    if any(a is None for a in args):
        return None                  # the unknown placeholder is a D5 failure
    arguments = [a for a in args if a is not None]
    if program == "install.sh":
        problem, rest = check_install_args(arguments)
        if problem:
            return f"{problem}."
        if rest:
            wizard = parse_command("forgecommand", ["setup", "wizard", *rest])
            return f"the setup wizard options after `--` are refused: {wizard}" if wizard else None
        return None
    problem = parse_command(program, arguments)
    return f"{program} does not accept this command: {problem}" if problem else None


# ---------------------------------------------------------------------------------------------------------- D9a
_PROSE_PATTERNS = (
    ("edit-word", re.compile(r"\bedit\w*", re.IGNORECASE)),
    ("open-in-editor", re.compile(r"\bopen\b[^.\n]*\beditor\b", re.IGNORECASE)),
    ("editor-program", re.compile(r"\b(?:nano|vim?)\b|\$\{?EDITOR\}?|\bEDITOR\b")),
    ("sed-in-place", re.compile(r"\bsed\s+(?:-[A-Za-z]*i[A-Za-z]*|--in-place)")),
    ("change-in-config", re.compile(r"\bchang\w*\b[^.\n]*\bin\b[^.\n]*\.(?:toml|json|yaml|yml|env|conf)\b", re.IGNORECASE)),
)
_TEE = re.compile(r"(?:^|[\s|;&])tee\b")
_PARAGRAPH_START = re.compile(r"^(?:#|\||>|[-*]\s|\d+\.\s)")


def _prose_units(text: str) -> list[tuple[int, str, bool]]:
    """(line, text, is command block) for each paragraph (consecutive plain lines joined), each other line alone, and each command line of a bash block."""
    units: list[tuple[int, str, bool]] = []
    lines = text.splitlines()
    fence = ""
    paragraph: list[str] = []
    start = 0
    for number, raw in enumerate(lines, 1):
        line = raw.rstrip()
        if fence:
            if line == "```":
                fence = ""
            elif fence == "bash":
                units.append((number, line, True))
            continue
        opened = _FENCE_OPEN.match(line)
        plain = bool(line.strip()) and not opened and not _PARAGRAPH_START.match(line)
        if plain:
            if not paragraph:
                start = number
            paragraph.append(line.strip())
            continue
        if paragraph:
            units.append((start, " ".join(paragraph), False))
            paragraph = []
        if opened:
            fence = (line[3:].split() or ["none"])[0]
        elif line.strip():
            units.append((number, line, False))
    if paragraph:
        units.append((start, " ".join(paragraph), False))
    return units


def _product_subcommand_words(unit: str) -> set[str]:
    """Whole words of a ``forgecommand`` command line (D4 parses it with the real CLI and forbids redirection on it), so a subcommand named ``edit`` is not an edit instruction."""
    try:
        words = shlex.split(unit, comments=True)
    except ValueError:
        return set()
    if words[:1] == ["sudo"]:
        words = words[1:]
    if words[:2] == ["docker", "compose"] or (words[:1] == ["kubectl"] and "exec" in words):            # (the container and cluster guides run the same command through compose exec or kubectl exec: the words after the program are the subcommand)
        found = [i for i, w in enumerate(words) if w in ("forgecommand", "forgecommand-entrypoint")]
        words = words[found[0]:] if found else []
        words[:1] = ["forgecommand"]
    return {w.lower() for w in words[1:] if not w.startswith("-")} if words[:1] == ["forgecommand"] else set()


_COMMAND_SPAN = re.compile(r"`forgecommand [^`\n]*`")


def _inside_command_span(unit: str, start: int) -> bool:
    """True when the word at ``start`` sits inside an inline-code span that names a product command (`forgecommand models edit`): the word is a command name there, not an instruction to edit a file."""
    return any(span.start() <= start < span.end() for span in _COMMAND_SPAN.finditer(unit))


def check_no_editing(path: str, text: str) -> list[Failure]:
    out: list[Failure] = []
    for number, unit, is_command in _prose_units(text):
        subcommands = _product_subcommand_words(unit) if is_command else set()
        for kind, pattern in _PROSE_PATTERNS:
            for found in pattern.finditer(unit):
                if kind == "edit-word" and found.group(0).lower() in subcommands:
                    continue
                if kind == "edit-word" and not is_command and _inside_command_span(unit, found.start()):
                    continue
                out.append(_fail(path, number, "D9a", kind, found.group(0).lower(), f"The document tells the reader to edit a file ({found.group(0)}); users never edit configuration files.",
                                 "use a forgecommand command or a page in the interface; if none exists, leave the step out and file it in the solo log."))
        if is_command:
            events = scan_line(unit).events
            for kind, detail in events:
                if kind == "redirect-out" and detail != "/dev/null" and not detail.startswith("&"):
                    out.append(_fail(path, number, "D9a", "redirect-into-path", unit, "A command writes its output into a file with a redirection.", "use the command's own option to save output, or show the output as text."))
            if _TEE.search(unit):
                out.append(_fail(path, number, "D9a", "tee-into-path", unit, "A command writes into a file with tee.", "use the command's own option to save output, or show the output as text."))
    return [f for f in out if (f.path, f.key) not in D9A_EXCEPTIONS]


# ---------------------------------------------------------------------------------------------------------- D7: bold is a page or control name
TEMPLATES = ROOT / "src" / "forgecommand" / "templates"
SHARED_FILES = ("chrome.html", "shell.js", "sidebar.js")       # the sidebar and safety bar every page carries
PAGE_FILES = {                                                  # route -> the page's template and its own JS
    "/work": ("dashboard.html", "dashboard.js", "fleet.js"),
    "/review": ("review.html", "review.js"),
    "/skills": ("skills.html", "skills.js"),
    "/account": ("account.html", "account.js"),
    "/admin": ("admin.html", "admin.js", "fleet.js"),
    "/sign-in": ("sign-in.html", "sign-in.js"),
    "/status": ("status.html", "status.js", "fleet.js"),
    "/agent-map": ("agent-map.html", "agent-map.js"),
    "/environments": ("environments.html", "environments.js"),
    "/docs": ("docs.html", "docs.js"),
}
GUIDE_PAGES = {                                                 # a UI guide -> its page; a guide not listed here is a CLI or reference guide, where bold has no meaning
    "docs/guides/docs-page.md": "/docs",
    "docs/guides/ask-for-work.md": "/work",
    "docs/guides/project-controls.md": "/work",
    "docs/guides/answer-a-decision.md": "/work",
    "docs/guides/cancel-with-a-reason.md": "/review",
    "docs/guides/reject-with-direction.md": "/review",
    "docs/guides/review-page.md": "/review",
    "docs/guides/admin-page.md": "/admin",
    "docs/guides/read-status.md": "/status",
    "docs/guides/agent-map.md": "/agent-map",
    "docs/guides/approve-a-script.md": "/skills",
    "docs/guides/skills.md": "/skills",
    "docs/guides/sign-in.md": "/sign-in",
    "docs/guides/environments.md": "/environments",
    "docs/guides/plan-templates.md": "/admin",
    "docs/guides/adapters.md": "/admin",
}
_BOLD = re.compile(r"\*\*(.+?)\*\*")
_CODE_SPAN = re.compile(r"`[^`]*`")
_JS_STRING = re.compile(r"""'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)"|`((?:[^`\\]|\\.)*)`""")
_UI_ATTRIBUTES = ("aria-label", "title", "placeholder", "value")


def _collapse(text: str) -> str:
    return " ".join(text.split())


class _Labels(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.labels: set[str] = set()
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._skip += tag in {"script", "style"}
        self.labels.update(_collapse(v) for k, v in attrs if k in _UI_ATTRIBUTES and v)

    def handle_endtag(self, tag: str) -> None:
        self._skip -= tag in {"script", "style"} and self._skip > 0

    def handle_data(self, data: str) -> None:
        if not self._skip and data.strip():
            self.labels.add(_collapse(data))


def page_inventory(route: str, templates: Path = TEMPLATES) -> frozenset[str]:
    """Every label one page can show: template text nodes and ui attributes, plus string literals of its JS, shell.js and sidebar.js.  Other pages' labels are not included."""
    labels: set[str] = set()
    for name in PAGE_FILES[route] + SHARED_FILES:
        text = (templates / name).read_text(encoding="utf-8")
        if name.endswith(".html"):
            parser = _Labels()
            parser.feed(text)
            labels |= parser.labels
        else:
            for found in _JS_STRING.finditer(text):
                literal = next(g for g in found.groups() if g is not None)
                labels.add(_collapse(literal))
                labels.update(_collapse(part) for part in re.split(r"\$\{[^}]*\}", literal))
    labels.discard("")
    return frozenset(labels)


def check_ui_names(path: str, text: str, inventory: frozenset[str] | None) -> list[Failure]:
    """D7: every bold run in a guide is a page or control name on the guide's own page; a leading ``Note:`` is the one exception."""
    out: list[Failure] = []
    in_fence = False
    for number, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        for found in _BOLD.finditer(_CODE_SPAN.sub(lambda m: " " * len(m.group(0)), line)):
            run = _collapse(found.group(1))
            if run == "Note:" and line.startswith("> ") and found.start() == 2:
                continue
            if inventory is None:
                out.append(_fail(path, number, "D7", "bold-not-ui-name", run, f"Bold text ({run!r}) in a guide that names no page.", "write it as plain text, or as `code` for a command or value."))
            elif run not in inventory:
                out.append(_fail(path, number, "D7", "ui-name-not-on-page", run, f"Bold text ({run!r}) is not a label on this guide's page.", "use the label exactly as the page shows it, or write plain text."))
    return out


# ---------------------------------------------------------------------------------------------------------- all checks over one document
def check_document(path: str, text: str, covered: dict[str, str]) -> list[Failure]:
    blocks, notes, findings = read_blocks(path, text, covered)
    out = check_links(path, findings) + check_fences(path, blocks)
    notes_failures, noted = check_notes(path, blocks, notes)
    out += notes_failures
    for block in blocks:
        if block.language == "bash":
            out += check_bash(path, block.line + 1, block.text, block.line in noted)
    out += check_no_editing(path, text)
    if path.startswith("docs/guides/"):
        route = GUIDE_PAGES.get(path)
        out += check_ui_names(path, text, page_inventory(route) if route else None)
    return out


def covered_documents() -> dict[str, str]:
    """The listed documents: repository path -> document id."""
    listed = user_docs.read_manifest((ROOT / user_docs.MANIFEST_PATH).read_text(encoding="utf-8"))
    return {p: user_docs.document_id(p) for p in listed}


def shipped_documents() -> dict[str, str]:
    """Every Markdown file of the shipped copy, keyed by the repository path it stands for (``docs/...``), with its text."""
    docs = SHIPPED / "docs"
    return {"docs/" + p.relative_to(docs).as_posix(): p.read_text(encoding="utf-8") for p in sorted(docs.rglob("*.md"))}


def real_failures() -> list[Failure]:
    covered = covered_documents()
    listed_text = {p: (ROOT / p).read_text(encoding="utf-8") for p in covered}
    out = check_shipped(listed_text, shipped_documents())
    for path, text in listed_text.items():
        out += check_document(path, text, covered)
    return out


# ---------------------------------------------------------------------------------------------------------- inline commands
# The bash-block checks above never see a command written as a code span in prose.  This one reads every `forgecommand ...` span and walks it
# through the real argument parser tables without running the parser, so a renamed subcommand or flag shows up here.
_INLINE_SPAN = re.compile(r"`(forgecommand [^`\n]*)`")


def inline_spans(text: str) -> list[tuple[int, str]]:
    """(line, span text) for each single-backtick span that starts ``forgecommand `` outside code fences (a paragraph's wrapped lines are joined first)."""
    return [(number, found.group(1).strip()) for number, unit, is_command in _prose_units(text) if not is_command for found in _INLINE_SPAN.finditer(unit)]


def inline_problem(span: str) -> str | None:
    """Why the command in ``span`` does not match the real parser tables, or None.  Required flags are not enforced; placeholders and values are skipped."""
    try:
        tokens = shlex.split(span)
    except ValueError:
        tokens = span.split()
    return _inline_tokens_problem(tokens)


def _inline_tokens_problem(tokens: list[str]) -> str | None:
    """A ``|`` in any word is refused: a reader who pastes the span runs a pipe.  ``--`` ends the options, so the words after it belong to another program."""
    if any("|" in token for token in tokens):
        return "`|` in an inline command: write each command out as its own span (a reader who pastes it runs a pipe)"
    found = walk(tokens[1:], cli.build_parser(), "forgecommand")
    if not found:
        return None
    first = found[0]
    return f"{first.word} is not an option of `{first.where}`" if first.kind == "flag" else f"{first.word} is not a command under `{first.where}`"


def inline_failures() -> list[tuple[str, int, str, str]]:
    """(path, line, span, reason) for every failing inline command in the listed documents; a span that repeats in one document is reported once."""
    out: list[tuple[str, int, str, str]] = []
    for path in covered_documents():
        seen: set[str] = set()
        for line, span in inline_spans((ROOT / path).read_text(encoding="utf-8")):
            problem = inline_problem(span)
            if problem and span not in seen:
                seen.add(span)
                out.append((path, line, span, problem))
    return out


# BEGIN INLINE ALLOWANCE (the inline commands that fail today; it only shrinks)
INLINE_ALLOWANCE: frozenset[tuple[str, str]] = frozenset({
})
# END INLINE ALLOWANCE

# BEGIN ALLOWANCE (generated once from the real failures; it only shrinks)
ALLOWANCE: frozenset[tuple[str, str, str]] = frozenset({
    # docs/guides/offline-bundle.md
    ('docs/guides/offline-bundle.md', 'D3', 'missing-note:./install.sh --bundle /path/to/forgecommand-bundle --expecte'),
    # docs/guides/setup-wizard.md
    ('docs/guides/setup-wizard.md', 'D3', 'missing-note:./install.sh --worker'),
    ('docs/guides/setup-wizard.md', 'D3', 'missing-note:loginctl enable-linger $USER'),
    ('docs/guides/setup-wizard.md', 'D3', 'missing-note:systemctl --user enable --now forgecommand-workstation.servi'),
    ('docs/guides/setup-wizard.md', 'D4', 'redirect-out:forgecommand fleet draft --fleet-id "<fleet-id>" --deploymen'),
    ('docs/guides/setup-wizard.md', 'D9a', 'edit-word:edit'),
    ('docs/guides/setup-wizard.md', 'D9a', 'redirect-into-path:forgecommand fleet draft --fleet-id "<fleet-id>" --deploymen'),
    # docs/operations/certificates.md
    ('docs/operations/certificates.md', 'D5', 'capital-placeholder:DIGEST'),
    ('docs/operations/certificates.md', 'D5', 'capital-placeholder:NEW_SHA256'),
    ('docs/operations/certificates.md', 'D5', 'capital-placeholder:SHA256'),
})
# END ALLOWANCE


# ====================================================================================================== tests
PATH = "docs/guides/example.md"
COVERED = {PATH: "example", "docs/guides/other.md": "other"}
HEAD = "# Title\n\nSummary.\n\n## Part\n\n"
CLEAN = "forgecommand fleet list"
NOTE_DOCKER = f"> **Note:** {NOT_RUN_PREFIX} needs Docker.\n\n"


def fence(language: str, *lines: str) -> str:
    return "```" + language + "\n" + "\n".join(lines) + "\n```\n"


_LEGACY_NOTE = re.compile(r"^> \*\*Note:\*\* " + re.escape(NOT_RUN_PREFIX) + r" (.+?)\.?\n\n$")
_SLUGS = {reason: slug for slug, reason in user_docs.NOT_TESTED_REASONS.items()}


def old_bash(*lines: str, note: str = "") -> str:
    """A bash block in the old form: the note, then a plain fence."""
    return note + fence("bash", *lines)


def bash(*lines: str, note: str = "") -> str:
    """A bash block.  A valid old-form note becomes the fence marker, so a served guide reads it the way it is written now."""
    found = _LEGACY_NOTE.match(note)
    if found and found.group(1) in _SLUGS:
        return fence("bash not-tested=" + _SLUGS[found.group(1)], *lines)
    return old_bash(*lines, note=note)


def run_checks(body: str, path: str = PATH) -> list[Failure]:
    return check_document(path, HEAD + body, {**COVERED, path: "example"})


def summary(failures: list[Failure]) -> str:
    return "; ".join(f"{f.check} {f.key}" for f in failures) or "no failures"


class SeededTests(unittest.TestCase):
    """Each input below is built to fail one check (or, for the clean ones, to pass them all); the assertion names the check and the kind of failure."""

    def assert_caught(self, check: str, kind: str, body: str, path: str = PATH) -> None:
        failures = run_checks(body, path)
        self.assertTrue(any(f.check == check and f.key.split(":", 1)[0] == kind for f in failures), f"{check}/{kind} should fail this input, but the failures are: {summary(failures)}")

    def assert_clean(self, body: str, path: str = PATH) -> None:
        failures = run_checks(body, path)
        self.assertEqual(failures, [], f"this input should pass every check: {[f.message for f in failures]}")

    def assert_caught_each(self, check: str, cases: dict[str, str]) -> None:
        for kind, body in cases.items():
            with self.subTest(check=check, kind=kind):
                self.assert_caught(check, kind, body)

    # ------------------------------------------------------------------------------------------------- the clean baseline
    def test_clean_documents_pass_every_check(self) -> None:
        self.assert_clean(bash(CLEAN))
        self.assert_clean(bash("forgecommand setup wizard --resume", "forgecommand-worker reset --plan", "ls -l"))
        self.assert_clean(bash('forgecommand token revoke "<token-id>" --reason "<reason>"'))
        self.assert_clean(bash("forgecommand token revoke tok-1 --reason '$(not run)'"))
        self.assert_clean(bash("# a comment that says forgecommand | head is not a command", CLEAN))
        self.assert_clean(fence("text", "forgecommand: error: refused", "edit nothing here") + fence("json", '{"a": 1}'))
        self.assert_clean("A link to [the other guide](other.md) and to [the web](https://example.test/x).\n")
        self.assert_clean(bash(CLEAN, "ls | wc -l"))                                   # other programs may be compound
        self.assert_clean(bash("./install.sh --worker", note=f"> **Note:** {NOT_RUN_PREFIX} needs a remote machine\n\n"))

    # ------------------------------------------------------------------------------------------------- D1
    def test_d1_a_link_outside_the_covered_set_fails(self) -> None:
        self.assert_caught("D1", "link", "See [the config](../../src/forgecommand/cli.py) for details.\n")
        self.assert_caught("D1", "link", "See [a guide](workstation-setup.md) for details.\n")

    def test_d1_a_link_to_a_covered_document_passes(self) -> None:
        self.assert_clean("See [the other guide](other.md#part) and [this one](#part).\n")

    def test_d1_a_shipped_document_that_is_not_listed_fails(self) -> None:
        failures = check_shipped({PATH: "a"}, {PATH: "a", "docs/guides/secret.md": "b"})
        self.assertEqual([(f.check, f.key.split(":")[0]) for f in failures], [("D1", "unlisted-shipped")])

    def test_d1_a_shipped_copy_that_differs_fails(self) -> None:
        failures = check_shipped({PATH: "new text"}, {PATH: "old text"})
        self.assertEqual([(f.check, f.key.split(":")[0]) for f in failures], [("D1", "shipped-differs")])
        self.assertEqual(check_shipped({PATH: "same"}, {PATH: "same"}), [])

    # ------------------------------------------------------------------------------------------------- D2
    def test_d2_fence_classes(self) -> None:
        self.assert_caught("D2", "unlabelled", "```\nforgecommand fleet list\n```\n")
        for language in ("python", "sh", "shell", "console", "yml", "BASH"):
            with self.subTest(check="D2", language=language):
                self.assert_caught("D2", f"unknown-language-{language}", fence(language, "x"))
        for language in LANGUAGES_SHOWN:
            with self.subTest(check="D2 passes", language=language):
                self.assert_clean(fence(language, "x"))

    # ------------------------------------------------------------------------------------------------- D3
    def test_d3_notes(self) -> None:
        self.assert_caught("D3", "missing-note", bash("docker ps"))
        self.assert_caught("D3", "missing-note", bash("kubectl get pods"))
        self.assert_caught("D3", "missing-note", bash("./install.sh"))
        self.assert_caught("D3", "missing-note", bash("sudo apt install python3"))
        self.assert_caught("D3", "missing-note", bash("ls && systemctl --user status x"))
        self.assert_caught("D3", "missing-note", bash("docker ps", note="> **Note:** This needs Docker.\n\n"))
        self.assert_caught("D3", "missing-note", bash("docker ps", note=f"> **Note:** {NOT_RUN_PREFIX} needs Docker.\n\nSome words between.\n\n"))
        self.assert_caught("D3", "stray-note", f"> **Note:** {NOT_RUN_PREFIX} needs Docker.\n\n" + fence("text", "x"))
        self.assert_caught("D3", "stray-note", f"> **Note:** {NOT_RUN_PREFIX} needs Docker.\n\nSome words.\n")

    def test_d3_the_old_note_form_is_rejected_and_the_message_names_the_fence_marker(self) -> None:
        self.assert_caught("D3", "old-note", old_bash("docker ps", note=f"> **Note:** {NOT_RUN_PREFIX} needs Docker.\n\n"))
        self.assert_caught("D3", "old-note", old_bash("ls", note=f"> **Note:** {NOT_RUN_PREFIX} needs Docker.\n\n"))
        self.assertIn("not-tested=", next(f.message for f in run_checks(old_bash("docker ps", note=NOTE_DOCKER)) if f.key.startswith("old-note")))

    def test_d3_a_fence_marker_gives_the_reason_for_each_slug(self) -> None:
        for slug in user_docs.NOT_TESTED_REASONS:
            with self.subTest(check="D3 passes", slug=slug):
                self.assert_clean(fence("bash not-tested=" + slug, "docker ps"))

    def test_d3_a_note_with_a_listed_reason_passes_for_each_reason(self) -> None:
        for reason in NOT_RUN_REASONS:
            for end in ("", "."):
                with self.subTest(check="D3 passes", reason=reason):
                    self.assert_clean(bash("docker ps", note=f"> **Note:** {NOT_RUN_PREFIX} {reason}{end}\n\n"))
    # ------------------------------------------------------------------------------------------------- D4
    def test_d4_each_escape_form_fails(self) -> None:
        self.assert_caught_each("D4", {
            "pipe": bash("forgecommand fleet list | head"),
            "and": bash("forgecommand fleet list && forgecommand fleet list"),
            "or": bash("forgecommand fleet list || true"),
            "semicolon": bash("forgecommand fleet list; ls"),
            "background": bash("forgecommand fleet list &"),
            "substitution": bash("forgecommand fleet check-id $(ls)"),
            "backtick": bash("forgecommand fleet check-id `ls`"),
            "redirect-out": bash("forgecommand fleet list > out.txt"),
            "redirect-in": bash("forgecommand fleet list < in.txt"),
            "variable": bash("forgecommand fleet check-id $ID"),
            "dollar-quote": bash("forgecommand fleet check-id $'x'"),
            "parenthesis": bash("(forgecommand fleet list)"),
            "process-substitution": bash("forgecommand fleet check-id <(ls)"),
            "unbalanced-quote": bash("forgecommand fleet check-id 'x"),
            "function-definition": bash("f() { forgecommand fleet list; }"),
        })

    def test_d4_each_escape_form_fails_in_its_second_spelling(self) -> None:
        self.assert_caught("D4", "redirect-out", bash("forgecommand fleet list 2> errors.txt"))
        self.assert_caught("D4", "redirect-out", bash("forgecommand fleet list >> out.txt"))
        self.assert_caught("D4", "redirect-out", bash("forgecommand fleet list &> out.txt"))
        self.assert_caught("D4", "redirect-out", bash("forgecommand fleet list 2>&1"))
        self.assert_caught("D4", "redirect-in", bash("forgecommand fleet list <<EOF"))
        self.assert_caught("D4", "variable", bash('forgecommand fleet check-id "${ID}"'))
        self.assert_caught("D4", "variable", bash('forgecommand fleet check-id "$ID"'))
        self.assert_caught("D4", "substitution", bash('forgecommand fleet check-id "$(ls)"'))
        self.assert_caught("D4", "backtick", bash('forgecommand fleet check-id "`ls`"'))
        self.assert_caught("D4", "function-definition", bash("function f {", "  forgecommand fleet list", "}"))

    def test_d4_indirect_calls_fail(self) -> None:
        self.assert_caught_each("D4", {
            "banned-word-eval": bash("eval forgecommand fleet list"),
            "banned-word-env": bash("env forgecommand fleet list"),
            "banned-word-command": bash("command forgecommand fleet list"),
            "banned-word-xargs": bash("echo x | xargs forgecommand fleet check-id"),
            "banned-word-exec": bash("exec forgecommand fleet list"),
        })
        self.assert_caught("D4", "product-name-elsewhere", bash("env X=1 forgecommand fleet list"))
        self.assert_caught("D4", "product-name-elsewhere", bash('echo "forgecommand fleet list" | sh'))
        self.assert_caught("D4", "dynamic-command", bash('"$HC" fleet list'))
        self.assert_caught("D4", "dynamic-command", bash("$(echo x) fleet list"))

    def test_d4_a_product_name_in_a_non_zero_position_fails(self) -> None:
        self.assert_caught_each("D4", {
            "product-name-elsewhere": bash('bash -c "forgecommand fleet list"'),
        })
        self.assert_caught("D4", "product-name-elsewhere", bash("sudo -u someone forgecommand fleet list", note=NOTE_DOCKER))
        self.assert_caught("D4", "product-name-elsewhere", bash("HC=forgecommand"))
        self.assert_caught("D4", "product-name-elsewhere", bash("PATH=. forgecommand fleet list"))
        self.assert_caught("D4", "product-name-elsewhere", bash("bash ./install.sh --worker", note=NOTE_DOCKER))
        self.assert_caught("D4", "product-name-elsewhere", bash("ls;forgecommand fleet list"))
        self.assert_caught("D4", "product-name-elsewhere", bash("ls && forgecommand fleet list"))
        self.assert_caught("D4", "product-name-elsewhere", bash("kubectl exec pod -- forgecommand fleet list", note=NOTE_DOCKER))
        self.assert_caught("D4", "product-name-elsewhere", bash("forgecommand fleet check-id forgecommand-worker"))

    def test_d4_amendment_shipped_names_pass_in_allowlisted_argument_positions(self) -> None:
        for line in (
            "docker run --rm forgecommand:0.3.0",
            "docker run -d --name forgecommand --read-only --tmpfs /tmp:rw -v state:/var/lib/x forgecommand:0.3.0",
            "podman create registry.example.test/team/forgecommand:1.0",
            "docker build --pull=false -t forgecommand:0.3.0 .",
            "docker build --tag forgecommand:0.3.0 .",
            "podman build --tag=forgecommand:0.3.0 .",
            "docker pull registry.example.test/forgecommand:1.0",
            "docker push forgecommand:0.3.0",
            "docker tag forgecommand:0.3.0 registry.example.test/forgecommand:1.0",
            "docker save forgecommand:0.3.0",
            "docker image inspect forgecommand:0.3.0",
            "helm install forgecommand ./deploy/helm/forgecommand --namespace example",
            "helm upgrade forgecommand ./deploy/helm/forgecommand -f values.yaml",
            "helm uninstall forgecommand --namespace example",
            "helm status forgecommand",
            "helm template forgecommand ./deploy/helm/forgecommand",
            "docker compose -f deploy/compose/compose.yaml up -d forgecommand",
            "docker compose -f deploy/compose/compose.yaml logs -n 50 forgecommand",
            "docker compose restart forgecommand",
            "docker compose stop forgecommand",
            "docker compose ps forgecommand",
            "docker-compose logs -f forgecommand",
            "docker compose exec forgecommand ls",
            "docker compose -f deploy/compose/compose.yaml cp forgecommand:/var/lib/forgecommand/.runtime/backups/example ./state-backup",
            "docker compose cp ./runbook.md forgecommand:/var/lib/forgecommand/.runtime/state/docs/runbook.md",
            "kubectl -n example exec forgecommand-0 -- ls",
            "kubectl -n example logs forgecommand-0 -c migrate",
            "kubectl -n example get statefulset forgecommand",
            "kubectl -n example describe pod forgecommand-0",
        ):
            with self.subTest(line=line):
                self.assert_clean(bash(line, note=NOTE_DOCKER))

    def test_d4_amendment_program_positions_still_fail(self) -> None:
        for line in (
            "sudo forgecommand fleet list",
            "env X=1 forgecommand fleet list",
            "xargs forgecommand fleet list",
            'bash -c "forgecommand fleet list"',
            "docker run forgecommand:0.3.0 forgecommand status",
            "docker compose exec forgecommand forgecommand status",
            "exec forgecommand fleet list",
            "nohup forgecommand serve",
            "timeout 5 forgecommand fleet list",
            "docker run --entrypoint forgecommand example.test/img",
            "kubectl exec pod -- forgecommand status",
            "docker compose run --entrypoint forgecommand forgecommand status",
            "docker compose cp forgecommand:/etc/passwd ./x",
            "docker compose cp forgecommand:/var/lib/forgecommand/../../etc/passwd ./x",
            "docker compose cp forgecommand:/var/lib/forgecommand/x ./x forgecommand",
            "docker compose cp ./x forgecommand:/var/lib/forgecommand/x forgecommand",
        ):
            with self.subTest(line=line):
                self.assertTrue(any(f.check == "D4" for f in run_checks(bash(line, note="" if line.startswith("sudo") else NOTE_DOCKER))), f"should fail D4: {line}")

    def test_d4_amendment_2_kubectl_positions_pass(self) -> None:
        overrides = """--overrides='{"spec":{"containers":[{"name":"helper","volumeMounts":[{"name":"state","mountPath":"/var/lib/forgecommand"}]}]}}'"""
        for line in (
            "kubectl -n example scale statefulset/forgecommand --replicas=0",
            "kubectl -n example scale statefulset forgecommand --replicas 1",
            "kubectl -n example wait --for=condition=ready pod/forgecommand-0 --timeout=120s",
            "kubectl -n example wait --for condition=ready pod forgecommand-0 --timeout 120s",
            "kubectl -n example rollout status statefulset/forgecommand --timeout=300s",
            "kubectl -n example rollout status statefulset forgecommand",
            f'kubectl -n example run helper --rm -i --restart=Never --image="<image-repository>@sha256:<digest>" {overrides} -- upgrade plan',
            "kubectl -n example run helper --restart=Never --image=example.test/img --overrides '{\"spec\":{\"volumes\":[{\"name\":\"v\"}],\"x\":{\"mountPath\":\"/var/lib/forgecommand\"}}}'",
            "kubectl -n example run helper --rm -i --restart=Never --image=example.test/img -- upgrade plan",
            'kubectl -n example run helper --rm -i --restart=Never --image=example.test/img -- restore plan --from "<path-to-backup>" --into /var/lib/forgecommand-restored',
            'kubectl -n example cp "forgecommand-0:/var/lib/forgecommand/backups" "<path-to-backup>"',
        ):
            with self.subTest(line=line):
                self.assert_clean(bash(line, note=NOTE_DOCKER))

    def test_d4_amendment_2_kubectl_positions_still_fail(self) -> None:
        mount = '"volumeMounts":[{"name":"state","mountPath":"/var/lib/forgecommand"}]'
        for line, kind in (
            (f"""kubectl -n example run helper --image=example.test/img --overrides='{{"spec":{{"containers":[{{"command":["sh"],{mount}}}]}}}}'""", "kubectl-overrides"),
            (f"""kubectl -n example run helper --image=example.test/img --overrides='{{"spec":{{"containers":[{{"args":["x"],{mount}}}]}}}}'""", "kubectl-overrides"),
            ("""kubectl -n example run helper --image=example.test/img --overrides='{"spec":{"containers":[{"name":"forgecommand"}]}}'""", "product-name-elsewhere"),
            ("""kubectl -n example run helper --image=example.test/img --overrides='{"spec":{"x":{"path":"/var/lib/forgecommand"}}}'""", "product-name-elsewhere"),
            ("""kubectl -n example run helper --image=example.test/img --overrides='{"spec":{"x":{"mountPath":"forgecommand"}}}'""", "product-name-elsewhere"),
            ("kubectl -n example run helper --image=example.test/img --overrides='not json'", "kubectl-overrides"),
            ("kubectl -n example run helper --image=example.test/img -- no-such-command --bad", "kubectl-run-arguments"),
            ("kubectl -n example run helper --image=example.test/img -- upgrade", "kubectl-run-arguments"),
            ('kubectl -n example run helper --image=example.test/img -- restore plan --bogus "<path-to-backup>"', "kubectl-run-arguments"),
            ("kubectl -n example run helper --image=example.test/img --command -- forgecommand status", "product-name-elsewhere"),
            ("kubectl -n example scale deploy/other forgecommand-0 -- forgecommand status", "product-name-elsewhere"),
        ):
            with self.subTest(line=line):
                self.assert_caught("D4", kind, bash(line, note=NOTE_DOCKER))

    def test_d4_amendment_2_quoted_heredoc_body_is_data(self) -> None:
        body = ("kind: PersistentVolumeClaim", "metadata:", "  name: forgecommand-restore", "spec:", "  resources: forgecommand", "  note: forgecommand status | sh \\")
        self.assert_clean(bash("kubectl -n example apply -f - <<'EOF'", *body, "EOF", note=NOTE_DOCKER))
        self.assert_clean(bash("kubectl -n example apply -f - <<-'EOF'", *body, "\tEOF", "ls", note=NOTE_DOCKER))
        self.assertEqual([(o, k) for o, _l, k in logical_units("kubectl apply -f - <<'EOF'\nforgecommand x \\\nbody\nEOF\nls")], [(0, "command"), (1, "body"), (2, "body"), (3, "body"), (4, "command")])
        self.assert_clean(bash('kubectl apply -n "$NAMESPACE" -f - <<\'EOF\'', "apiVersion: v1", "kind: PersistentVolumeClaim", "metadata:", "  name: restore", "EOF", note=NOTE_DOCKER))
        for opener in ("bash <<'EOF'", "sh <<'EOF'", "cat <<'EOF'", "python3 - <<'EOF'", "kubectl exec -i forgecommand-0 -- sh <<'EOF'", "kubectl get pods -f - <<'EOF'", "kubectl apply -f x.yaml <<'EOF'"):
            with self.subTest(opener=opener):
                self.assert_caught("D4", "heredoc-not-data", bash(opener, "ls", "EOF", note=NOTE_DOCKER))
        self.assert_caught("D4", "parse", bash("bash <<'EOF'", "forgecommand restore", "EOF", note=NOTE_DOCKER))
        self.assert_caught("D4", "heredoc-unquoted", bash("kubectl -n example apply -f - <<EOF", "kind: Pod", "EOF", note=NOTE_DOCKER))
        self.assert_caught("D4", "heredoc-unquoted", bash("kubectl -n example apply -f - << EOF", "kind: Pod", "EOF", note=NOTE_DOCKER))
        self.assert_caught("D9a", "redirect-into-path", bash("kubectl -n example apply -f - <<'EOF'", "kind: Pod", "cat > /etc/passwd", "EOF", note=NOTE_DOCKER))
        self.assert_caught("D9a", "edit-word", bash("kubectl -n example apply -f - <<'EOF'", "edit the file", "EOF", note=NOTE_DOCKER))
        self.assert_caught("D4", "heredoc-not-data", bash("forgecommand status <<'EOF'", "x", "EOF"))      # a product line takes no heredoc

    def test_d4_a_name_that_only_starts_like_a_product_is_not_a_product(self) -> None:
        self.assert_clean(bash("ls forgecommand-workstation.service", "ls ~/.local/share/forgecommand/release-one", "ls systemd:forgecommand-oidc-secret"))

    def test_d4_sudo_only_in_a_block_with_a_note(self) -> None:
        self.assert_caught("D4", "sudo-in-run-block", bash("sudo forgecommand fleet list"))
        self.assert_caught("D4", "sudo-in-run-block", bash("ls && sudo ls"))
        self.assert_clean(bash("sudo forgecommand fleet list", note=f"> **Note:** {NOT_RUN_PREFIX} needs administrator rights on the machine.\n\n"))
        self.assert_clean(bash("sudo apt install python3", note=f"> **Note:** {NOT_RUN_PREFIX} needs administrator rights on the machine.\n\n"))

    def test_d4_a_continuation_is_joined_before_the_line_is_read(self) -> None:
        self.assert_caught("D4", "pipe", bash("forgecommand fleet list \\", "  | head"))
        self.assert_caught("D4", "parse", bash("forgecommand fleet list \\", "  --no-such-option"))
        self.assert_caught("D4", "semicolon", bash("forgecommand fleet list \\", "  ; ls"))
        self.assert_clean(bash("forgecommand token revoke tok-1 \\", '  --reason "replaced"'))
        failures = run_checks(bash("ls", "forgecommand fleet list \\", "  | head"))
        self.assertEqual({f.line for f in failures if f.key.startswith("pipe")}, {HEAD.count("\n") + 3}, "the failure should name the line where the command starts")

    def test_d4_a_command_that_the_program_does_not_accept_fails(self) -> None:
        self.assert_caught("D4", "parse", bash("forgecommand frobnicate"))                          # an unknown subcommand
        self.assert_caught("D4", "parse", bash("forgecommand fleet draft --fleet-id"))              # a missing option value
        self.assert_caught("D4", "parse", bash("forgecommand fleet list --no-such-option"))
        self.assert_caught("D4", "parse", bash("forgecommand"))
        self.assert_caught("D4", "parse", bash("forgecommand-worker enroll --controller worker.example.test:9443"))   # --code is required
        self.assert_caught("D4", "parse", bash("forgecommand-worker frobnicate"))
        self.assert_clean(bash("forgecommand-worker enroll --controller worker.example.test:9443 --code -", "forgecommand-worker status"))
        self.assert_clean(bash("forgecommand --help"))

    def test_d4_install_sh_options_are_checked_against_the_table(self) -> None:
        note = f"> **Note:** {NOT_RUN_PREFIX} needs a release bundle.\n\n"
        for kind, line in {
            "--worker with --kubernetes": "./install.sh --worker --kubernetes",
            "--expected-sha256 without --bundle": './install.sh --expected-sha256 "<digest>"',
            "--worker then --": "./install.sh --worker -- --plain",
            "--kubernetes then --": "./install.sh --kubernetes -- --plain",
            "--bundle without a value": "./install.sh --bundle",
            "--expected-sha256 without a value": './install.sh --bundle "<path-to-bundle>" --expected-sha256',
            "--no-expected-sha256 without --bundle": "./install.sh --no-expected-sha256",
            "--bundle without a digest or the opt-out": './install.sh --bundle "<path-to-bundle>"',
            "both digest options": './install.sh --bundle "<path-to-bundle>" --expected-sha256 "<digest>" --no-expected-sha256',
            "an option where a value belongs": "./install.sh --bundle --worker",
            "an unknown option": "./install.sh --frobnicate",
            "a stray word": "./install.sh now",
            "wizard options it refuses": "./install.sh -- --no-such-wizard-option",
        }.items():
            with self.subTest(check="D4", kind=kind):
                self.assert_caught("D4", "parse", bash(line, note=note))
        for line in ("./install.sh", "./install.sh --worker", "./install.sh --kubernetes", './install.sh --bundle "<path-to-bundle>" --no-expected-sha256', './install.sh --bundle "<path-to-bundle>" --expected-sha256 "<digest>"',
                     "./install.sh --help", "./install.sh -- --plain", "./install.sh -- --resume"):
            with self.subTest(check="D4 passes", line=line):
                self.assert_clean(bash(line, note=note))

    def test_d4_single_quotes_hide_the_shell_features(self) -> None:
        self.assert_clean(bash("forgecommand token revoke tok-1 --reason 'a | b && c; d > e $(f) `g` $H'"))
        self.assert_caught("D4", "pipe", bash('forgecommand token revoke tok-1 --reason a | b'))
        self.assert_clean(bash('forgecommand token revoke tok-1 --reason "a | b && c; d > e"'))

    # ------------------------------------------------------------------------------------------------- D5
    def test_d5_placeholders(self) -> None:
        self.assert_caught("D5", "unquoted-placeholder", bash("forgecommand token revoke <token-id> --reason x"))
        self.assert_caught("D5", "single-quoted-placeholder", bash("forgecommand token revoke '<token-id>' --reason x"))
        self.assert_caught("D5", "capital-placeholder", bash("forgecommand fleet check-id FLEET_ID"))
        self.assert_caught("D5", "capital-placeholder", bash("forgecommand setup reset --confirm DIGEST"))
        self.assert_caught("D5", "capital-placeholder", bash("forgecommand fleet check-id --fleet-id=NAME"))
        self.assert_caught("D5", "capital-placeholder", bash("docker inspect x THE-SERVICE", note=NOTE_DOCKER))
        self.assert_caught("D5", "bad-shape", bash('forgecommand setup reset --confirm "<DIGEST>"'))
        self.assert_caught("D5", "bad-shape", bash('forgecommand setup reset --confirm "<the_digest>"'))
        self.assert_caught("D5", "unknown-placeholder", bash('forgecommand setup reset --confirm "<no-such-thing>"'))
        self.assert_caught("D5", "unknown-placeholder", bash("ls <no-such-thing>"))

    def test_d5_a_known_placeholder_in_double_quotes_passes(self) -> None:
        for name in PLACEHOLDERS:
            with self.subTest(check="D5 passes", placeholder=name):
                self.assert_clean(bash(f'ls "<{name}>"'))
        self.assert_clean(bash('forgecommand setup reset --confirm "<digest>"', 'forgecommand fleet check-id "<fleet-id>"'))

    def test_d5_a_command_with_a_placeholder_is_parsed_with_the_scratch_value(self) -> None:
        self.assert_caught("D4", "parse", bash('forgecommand fleet list --no-such-option "<digest>"'))
        self.assertEqual(substitute('"<digest>"'.strip('"')), PLACEHOLDERS["digest"])
        self.assertIsNone(substitute("<no-such-thing>"))

    # ------------------------------------------------------------------------------------------------- D9a
    def test_d9a_prose_that_tells_the_reader_to_edit_a_file_fails(self) -> None:
        self.assert_caught_each("D9a", {
            "edit-word": "Edit the file and save it.\n",
        })
        self.assert_caught("D9a", "edit-word", "Then you edit the settings.\n")
        self.assert_caught("D9a", "open-in-editor", "Open the file in an editor and look.\n")
        self.assert_caught("D9a", "open-in-editor", "Open it\nin your editor.\n")
        self.assert_caught("D9a", "editor-program", "Run nano on the file.\n")
        self.assert_caught("D9a", "editor-program", "Use vim to change it.\n")
        self.assert_caught("D9a", "editor-program", "Use vi to change it.\n")
        self.assert_caught("D9a", "editor-program", "Set $EDITOR first.\n")
        self.assert_caught("D9a", "sed-in-place", "Run sed -i to fix the line.\n")
        self.assert_caught("D9a", "change-in-config", "Change the port in settings.toml.\n")
        self.assert_caught("D9a", "change-in-config", "Change the port in the file forge.json.\n")
        self.assert_caught("D9a", "change-in-config", "Change it in app.yaml.\n")
        self.assert_caught("D9a", "change-in-config", "Changing the value in .env now.\n")
        self.assert_caught("D9a", "change-in-config", "Change the limit in forge.conf.\n")

    def test_d9a_commands_that_write_a_file_fail(self) -> None:
        self.assert_caught("D9a", "editor-program", bash("nano settings.toml"))
        self.assert_caught("D9a", "editor-program", bash("vim settings.toml"))
        self.assert_caught("D9a", "editor-program", bash('${EDITOR} settings.toml'))
        self.assert_caught("D9a", "editor-program", bash("$EDITOR settings.toml"))
        self.assert_caught("D9a", "sed-in-place", bash("sed -i s/a/b/ settings.toml"))
        self.assert_caught("D9a", "sed-in-place", bash("sed -ni s/a/b/p settings.toml"))
        self.assert_caught("D9a", "redirect-into-path", bash("echo port=1 > settings.toml"))
        self.assert_caught("D9a", "redirect-into-path", bash("echo port=1 >> settings.toml"))
        self.assert_caught("D9a", "redirect-into-path", bash("forgecommand fleet list > fleet.json"))
        self.assert_caught("D9a", "tee-into-path", bash("echo port=1 | tee settings.toml"))
        self.assert_caught("D9a", "tee-into-path", bash("echo port=1 | sudo tee /etc/x.conf", note=NOTE_DOCKER))
        self.assert_caught("D9a", "edit-word", bash("# edit the file", CLEAN))

    def test_d9a_reading_and_discarding_are_not_editing(self) -> None:
        self.assert_clean("The credit and the reddit.\n")                    # \bedit does not match inside a word
        self.assert_clean(bash("ls > /dev/null", "ls 2>&1", "cat settings.toml"))
        self.assert_clean(bash("sed s/a/b/ settings.toml"))
        self.assert_clean("You can read settings.toml, and change the value with the Settings page.\n")
        self.assert_clean(fence("text", "nano is only shown, in an output block"))
        self.assert_clean(bash('forgecommand assessments edit assess-one --name "Renamed" --plan'))    # the product's own subcommand, parsed by D4

    def test_d9a_edit_on_a_product_line_is_skipped_only_as_its_own_word(self) -> None:
        self.assert_caught("D9a", "edit-word", bash("forgecommand assessments list  # edit the file next", CLEAN))
        self.assert_caught("D9a", "edit-word", bash("echo edit settings.toml"))
        self.assert_caught("D9a", "edit-word", "Run forgecommand assessments edit, then edit the file.\n")

    def test_d9a_an_exception_needs_a_reason_and_removes_only_that_failure(self) -> None:
        failure = [f for f in run_checks("Edit nothing.\n") if f.check == "D9a"][0]
        D9A_EXCEPTIONS[(PATH, failure.key)] = "reads the file only"
        try:
            self.assertEqual([f for f in run_checks("Edit nothing.\n") if f.check == "D9a"], [])
            self.assert_caught("D9a", "sed-in-place", bash("sed -i s/a/b/ x"))
        finally:
            del D9A_EXCEPTIONS[(PATH, failure.key)]


class UiNameTests(unittest.TestCase):
    """D7: bold is a page or control name on the guide's own page; ``Note:`` is the one exception."""

    SKILLS = "docs/guides/approve-a-script.md"

    def check(self, line: str, path: str | None = None) -> list[Failure]:
        path = path or self.SKILLS
        return check_ui_names(path, line + "\n", page_inventory(GUIDE_PAGES[path]) if path in GUIDE_PAGES else None)

    def test_a_real_label_on_its_page_passes(self) -> None:
        self.assertEqual(self.check("Select **Review the approval**."), [])

    def test_note_passes(self) -> None:
        self.assertEqual(self.check("> **Note:** keep this."), [])

    def test_a_label_from_another_page_fails(self) -> None:
        self.assertIn("Queue", page_inventory("/work"))
        self.assertNotIn("Queue", page_inventory("/skills"))
        self.assertEqual([f.key.split(":")[0] for f in self.check("Select **Queue**.")], ["ui-name-not-on-page"])

    def test_a_made_up_label_fails(self) -> None:
        self.assertEqual([f.key.split(":")[0] for f in self.check("Select **Frobnicate the widget**.")], ["ui-name-not-on-page"])

    def test_bold_in_a_guide_with_no_page_fails(self) -> None:
        self.assertEqual([f.key.split(":")[0] for f in self.check("**Running again.** Text.", "docs/guides/install.md")], ["bold-not-ui-name"])

    def test_note_is_allowed_only_at_the_start_of_a_note(self) -> None:
        self.assertEqual(len(self.check("Text **Note:** here.")), 1)

    def test_bold_inside_code_is_not_bold(self) -> None:
        self.assertEqual(self.check("Run `a **b** c`.", "docs/guides/install.md"), [])

    def test_every_guide_page_route_has_files(self) -> None:
        for path, route in GUIDE_PAGES.items():
            self.assertIn(route, PAGE_FILES, path)
            self.assertTrue((ROOT / path).is_file(), path)


class TableTests(unittest.TestCase):
    def test_the_placeholder_table_is_well_formed(self) -> None:
        for name, value in PLACEHOLDERS.items():
            with self.subTest(placeholder=name):
                self.assertRegex(name, r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$")
                self.assertRegex(value, r"^[A-Za-z0-9./:_-][A-Za-z0-9./:_ -]*$", "a scratch value is harmless text: no quote, dollar, backtick or semicolon")
                self.assertFalse(value.startswith("-"))

    def test_the_closed_lists_are_what_the_contract_says(self) -> None:
        self.assertEqual(LANGUAGES, ("bash", "text", "output", "json", "yaml", "toml", "markdown"))
        self.assertEqual(len(NOT_RUN_REASONS), 12)
        self.assertEqual(PRODUCTS, ("forgecommand", "forgecommand-worker", "install.sh"))
        self.assertEqual(BANNED_WORDS, ("eval", "env", "command", "xargs", "exec"))

    def test_exceptions_and_literals_state_a_reason(self) -> None:
        self.assertEqual(D9A_EXCEPTIONS, {}, "an exception is added in the same change that explains it; none exists today")
        for key, reason in {**D9A_EXCEPTIONS, **UPPERCASE_LITERALS}.items():
            self.assertTrue(str(reason).strip(), f"{key} needs a reason")

    def test_the_install_table_matches_install_sh_help(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            done = subprocess.run(["bash", str(ROOT / "install.sh"), "--help"], capture_output=True, text=True, timeout=30, cwd=scratch, env=_quiet_env(scratch), check=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        section = done.stdout.split("\nOptions:\n", 1)[1].split("\n\n", 1)[0]
        options: dict[str, bool] = {}
        for entry in re.finditer(r"^  (-\S.*?)(?:\s{2,}|$)", section, re.MULTILINE):
            names, _, value = entry.group(1).partition(" ")
            for name in names.rstrip(",").split(","):
                options[name] = False
            if value and value != "--help" and not value.startswith("-"):
                options[names.rstrip(",")] = value.isupper()
            if names.endswith(","):
                options["--help"] = False
        self.assertEqual({**INSTALL_OPTIONS, "--": False}, options, "the table at the top of this file and `./install.sh --help` disagree about the options; update the table")
        flattened = " ".join(section.split())
        self.assertIn("--worker install for a worker machine (its own folder) and start `forgecommand-worker setup`; not combined with `--`", flattened)
        self.assertIn("not combined with `--worker` or `--`", flattened)
        self.assertEqual(INSTALL_NO_DASHDASH, ("--worker", "--kubernetes"))
        self.assertEqual(INSTALL_EXCLUSIVE, (("--worker", "--kubernetes"), ("--expected-sha256", "--no-expected-sha256")))
        self.assertIn("--expected-sha256 HEX", done.stdout)
        self.assertIn("[--bundle DIR (--expected-sha256 HEX | --no-expected-sha256)]", done.stdout)

    def test_install_sh_refuses_what_the_table_refuses(self) -> None:
        """Every case the table refuses is one the script itself refuses before it changes anything (it dies while reading its options)."""
        refused = [["--worker", "--kubernetes"], ["--expected-sha256", "abc"], ["--worker", "--", "--plain"], ["--kubernetes", "--", "--plain"], ["--bundle"], ["--bundle", "x", "--expected-sha256"], ["--frobnicate"], ["now"],
                    ["--no-expected-sha256"], ["--bundle", "x", "--expected-sha256", "abc", "--no-expected-sha256"]]
        with tempfile.TemporaryDirectory() as scratch:
            for args in refused:
                with self.subTest(arguments=args):
                    problem, _rest = check_install_args(args)
                    self.assertIsNotNone(problem, f"the table accepts {args}")
                    done = subprocess.run(["bash", str(ROOT / "install.sh"), *args], capture_output=True, text=True, timeout=30, cwd=scratch, env=_quiet_env(scratch), check=False)
                    self.assertNotEqual(done.returncode, 0, f"install.sh accepted {args}")
                    self.assertIn("ERROR:", done.stderr)
                    self.assertEqual(list(Path(scratch).iterdir()), [], "a refused install.sh command must not write anything")
        for args in (["--worker"], ["--kubernetes"], ["--bundle", "x", "--no-expected-sha256"], ["--bundle", "x", "--expected-sha256", "abc"], ["--help"], ["-h"], ["--", "--plain"]):
            self.assertEqual(check_install_args(args)[0], None, f"the table refuses {args}")


def _quiet_env(scratch: str) -> dict[str, str]:
    """An environment with no reach: its own HOME and XDG folders, no network settings."""
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": scratch, "XDG_DATA_HOME": scratch + "/data", "XDG_STATE_HOME": scratch + "/state", "XDG_CONFIG_HOME": scratch + "/config", "TMPDIR": scratch}


class EditWordInCommandNameTests(unittest.TestCase):
    """FC-40.2-UPGRADE-REWRITE: D9a skips the word "edit" inside an inline command name in prose, and still flags real "edit the file" prose."""

    def test_command_name_in_prose_is_not_flagged(self) -> None:
        self.assertEqual(check_no_editing("x.md", "Change a model with `forgecommand models edit` and look at the result.\n"), [])

    def test_edit_the_file_prose_is_still_flagged(self) -> None:
        self.assertEqual(len(check_no_editing("x.md", "Edit the file by hand, then run `forgecommand models edit`.\n")), 1)


class RestoreScriptCommandTests(unittest.TestCase):
    """FC-40.2k2c: every ``sh deploy/compose/restore.sh`` line in the guides uses a subcommand and options that the script's own ``-h`` text lists (narrow: the script is never run here)."""

    def test_guide_restore_script_lines_match_the_scripts_help(self) -> None:
        helptext = subprocess.run(["sh", str(ROOT / "deploy/compose/restore.sh"), "-h"], capture_output=True, text=True, timeout=30, check=True).stdout
        subcommands = set(re.findall(r"^  restore\.sh (plan|apply|use-volume)\b", helptext, re.MULTILINE))
        options = set(re.findall(r"^  (--[a-z0-9-]+)", helptext, re.MULTILINE))
        self.assertEqual(subcommands, {"plan", "apply", "use-volume"})
        seen = 0
        for path in ("docs/guides/install-container.md",):
            for line in (ROOT / path).read_text(encoding="utf-8").splitlines():
                if not line.startswith("sh deploy/compose/restore.sh "):
                    continue
                seen += 1
                words = shlex.split(line)
                self.assertIn(words[2], subcommands, line)
                self.assertTrue(all(w in options for w in words[3:] if w.startswith("--") and w != "--"), line)
                if words[2] != "use-volume":
                    self.assertIn("--backup", words, line)
                if words[2] == "apply":
                    self.assertIn("--confirm", words, line)
        self.assertGreaterEqual(seen, 3)


class KubernetesBundleCommandTests(unittest.TestCase):
    """FC-40.2k4: the Kubernetes bundle install and upgrade lines use only what the installer's and the bundle builder's own help list (narrow: neither is run here)."""

    def test_guide_install_sh_kubernetes_lines_and_the_bundle_builder_line_match_the_help(self) -> None:
        helptext = subprocess.run([str(ROOT / "install.sh"), "--help"], capture_output=True, text=True, timeout=60, check=True).stdout
        self.assertIn("./install.sh --kubernetes [--bundle DIR (--expected-sha256 HEX | --no-expected-sha256)]", helptext)
        seen = 0
        for line in (ROOT / "docs/guides/install-kubernetes.md").read_text(encoding="utf-8").splitlines():
            if not line.startswith("./install.sh --kubernetes"):
                continue
            seen += 1
            words = shlex.split(line)
            self.assertEqual([w for w in words if w.startswith("--")], ["--kubernetes", "--bundle", "--expected-sha256"], line)
            self.assertEqual(len(words), 6, line)
        self.assertGreaterEqual(seen, 2)
        build = subprocess.run([sys.executable, str(ROOT / "scripts/build_install_bundle.py"), "--help"], capture_output=True, text=True, timeout=60, check=True).stdout
        self.assertIn("--container-bundle", build)
        lines = [row for row in (ROOT / "docs/guides/offline-bundle.md").read_text(encoding="utf-8").splitlines() if row.startswith("python3 scripts/build_install_bundle.py") and "--container-bundle" in row]
        self.assertEqual(len(lines), 1)
        self.assertTrue(all(w in build for w in shlex.split(lines[0]) if w.startswith("--")))


class RealDocumentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.failures = real_failures()
        cls.actual = {(f.path, f.check, f.key) for f in cls.failures}

    def test_the_covered_set_is_the_listed_documents_and_the_shipped_copy(self) -> None:
        covered = covered_documents()
        self.assertEqual(len(covered), 36)
        self.assertEqual(sorted(set(shipped_documents()) - set(covered)), [], "a shipped document that is not listed is not checked")
        for path in covered:
            self.assertTrue((ROOT / path).is_file(), path)

    def test_no_document_has_a_failure_that_is_not_in_the_allowance(self) -> None:
        new = sorted((f for f in self.failures if (f.path, f.check, f.key) not in ALLOWANCE), key=lambda f: (f.path, f.line))
        self.assertEqual(new, [], "new failures in the user documents (fix the document, do not add to ALLOWANCE):\n" + "\n".join(f.message for f in new[:40]))

    def test_every_allowance_entry_still_fails(self) -> None:
        stale = sorted(ALLOWANCE - self.actual)
        self.assertEqual(stale, [], "these entries no longer fail: remove each one from ALLOWANCE (it only shrinks):\n" + "\n".join(f"{p}  {c}  {k}" for p, c, k in stale[:40]))

    def test_the_allowance_names_listed_documents_and_known_checks(self) -> None:
        covered = covered_documents()
        for path, check, key in ALLOWANCE:
            self.assertIn(path, covered, f"{path} is not a listed document")
            self.assertIn(check, ("D1", "D2", "D3", "D4", "D5", "D9a"))
            self.assertIn(":", key)

    def test_the_shortest_documents_are_clean_of_the_checks_that_matter_most(self) -> None:
        """The ten original guides name no command at all, so they carry no allowance entry."""
        guides = [p for p in covered_documents() if p.startswith("docs/guides/") and p.rsplit("/", 1)[1] in {
            "sign-in.md", "ask-for-work.md", "answer-a-decision.md", "project-controls.md", "cancel-with-a-reason.md", "reject-with-direction.md", "read-status.md", "agent-map.md",
            "approve-a-script.md", "password-authenticator.md"}]
        self.assertEqual(len(guides), 10)
        self.assertEqual([e for e in ALLOWANCE if e[0] in guides], [])


# D12 of FC-40.2-CONTRACT.md (r2): every `g:` cell of the coverage checklist, copied here because the repository cannot read the planning directory.
# `g:<file>` is docs/guides/<file>.md (a `/` in the file is a folder, as in operations/certificates); a bare `#anchor` after a comma reuses the previous file.
# The cell "Certificates and machine enrollment" (S) names the guide machines (40.2k3a); docs/operations/certificates.md stays the maintainer reference.
# `gap -> <slice>` cells are not listed: they name no section yet.  Every slice that closes a cell updates this table and the contract's table together.
COVERAGE_CHECKLIST: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Prerequisites", ("install#need", "offline-bundle#which", "install-container#need", "install-kubernetes#need")),
    ("Build / verify / hand over a bundle", ("offline-bundle#install-bundle", "offline-bundle#container-bundle", "offline-bundle#verify", "offline-bundle#digest")),
    ("Install", ("install#install", "install-container#bundle", "install-container#start", "install-kubernetes#install", "install-kubernetes#bundle", "offline-bundle#kubernetes-bundle")),
    ("First setup (wizard)", ("setup-wizard", "install#wizard", "install-container#wizard", "install-kubernetes#wizard")),
    ("Unattended setup (answers file)", ("setup-wizard#answers", "install-container#answers", "install-kubernetes#answers")),
    ("Open the dashboard", ("setup-wizard#complete", "install-container#listener", "install-kubernetes#dashboard")),
    ("Health, status, doctor", ("administer-from-the-cli#check", "install-container#check", "install-kubernetes#check")),
    ("Sign in, sign out, password, authenticator", ("sign-in", "password-authenticator")),
    ("Sign-in through an identity provider", ("identity-provider#provider", "identity-provider#secret", "identity-provider#configure", "identity-provider#check", "identity-provider#groups", "identity-provider#disable", "identity-provider#down", "identity-provider#sign-out", "identity-provider#problems", "install-container#identity-provider", "install-kubernetes#identity-provider")),
    ("Accounts, set-password links, device tokens", ("administer-from-the-cli#people", "administer-from-the-cli#passwords", "administer-from-the-cli#devices", "install-container#accounts", "install-kubernetes#accounts")),
    ("Settings (read)", ("administer-from-the-cli#settings", "install-container#settings", "install-kubernetes#settings")),
    ("Cloud access, keys (store, rotate, test, remove)", ("cloud-access", "install-container#cloud", "install-kubernetes#cloud")),
    ("Model servers (add, another machine)", ("install#remote-model", "setup-wizard", "cloud-access", "install-container#models", "install-kubernetes#need", "install-kubernetes#models")),
    ("Repositories (add or import after setup)", ("setup-wizard#repository", "administer-from-the-cli#repositories", "administer-from-the-cli#repo-add", "administer-from-the-cli#repo-pause", "install-container#repositories", "install-kubernetes#repositories")),
    ("Security assessments (the connection)", ("security-assessments#need", "security-assessments#key", "security-assessments#profile", "security-assessments#add", "security-assessments#check", "security-assessments#change", "security-assessments#enable", "security-assessments#probe", "security-assessments#disable", "security-assessments#remove", "security-assessments#runs", "security-assessments#retry", "security-assessments#waive", "security-assessments#stop", "security-assessments#cancel", "security-assessments#gate", "security-assessments#problems", "install-container#assessments", "install-kubernetes#assessments")),
    ("Certificates and machine enrollment", ("machines#code", "machines#enroll", "machines#approve", "machines#list", "machines#certificates", "machines#renew", "machines#revoke")),
    ("Upgrade (controller, then workers)", ("install#upgrade", "install-container#upgrade", "install-kubernetes#upgrade", "install-kubernetes#bundle-upgrade")),
    ("Backup (make, verify)", ("administer-from-the-cli#backups", "install-container#backup", "install-kubernetes#backup")),
    ("Backup copy off the machine / volume / cluster; scheduled backup", ("administer-from-the-cli#backup-copy", "install-container#backup-copy", "install-kubernetes#backup-copy", "install-kubernetes#backup-schedule")),
    ("Restore", ("administer-from-the-cli#restore", "install-container#restore", "install-kubernetes#restore")),
    ("Emergency stop and clearing it", ("administer-from-the-cli#emergency-stop", "read-status#top", "install-container#emergency-stop", "install-kubernetes#emergency-stop")),
    ("Logs and troubleshooting", ("install#problems", "setup-wizard#problems", "install-container#problems", "install-kubernetes#problems")),
    ("Uninstall (keep data / delete data)", ("install#uninstall", "install-container#remove", "install-kubernetes#remove")),
    ("Load your own documents", ("read-status#docs-sync", "install-container#docs", "install-kubernetes#docs")),
)


class InlineCommandTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.failures = inline_failures()

    def test_no_inline_command_fails_outside_the_allowance(self) -> None:
        new = [f for f in self.failures if (f[0], f[2]) not in INLINE_ALLOWANCE]
        self.assertEqual(new, [], f"{len(new)} inline commands do not match the parser (fix the guide, do not add to INLINE_ALLOWANCE):\n" + "\n".join(f"{p}:{n}  `{s}`  {r}" for p, n, s, r in new[:40]))

    def test_every_inline_allowance_entry_still_exists_and_fails(self) -> None:
        stale = sorted(INLINE_ALLOWANCE - {(f[0], f[2]) for f in self.failures})
        self.assertEqual(stale, [], "these inline commands are gone or now parse: remove each one from INLINE_ALLOWANCE (it only shrinks):\n" + "\n".join(f"{p}  `{s}`" for p, s in stale[:40]))

    def test_the_check_catches_a_made_up_command_and_flag_and_passes_the_global_flag_and_placeholders(self) -> None:
        self.assertIn("is not a command", inline_problem("forgecommand nosuchthing") or "")
        self.assertIn("`|` in an inline command: write each command out", inline_problem("forgecommand share grant|revoke") or "")
        self.assertIsNone(inline_problem("forgecommand policy set check NAME -- PROGRAM --stdio"))
        self.assertIn("is not an option", inline_problem("forgecommand policy set check NAME --nosuchflag -- PROGRAM") or "")
        self.assertIn("is not an option", inline_problem("forgecommand status --nosuchflag") or "")
        self.assertIsNone(inline_problem("forgecommand status"))
        self.assertIsNone(inline_problem("forgecommand status --json"))
        self.assertIsNone(inline_problem("forgecommand status NAME <id> ..."))
        self.assertEqual(inline_spans("Run `forgecommand status` or\n`forgecommand status\n--json`.\n\n```text\n`forgecommand nope`\n```\n"), [(1, "forgecommand status"), (1, "forgecommand status --json")])


class CodeBlockInAStepTests(unittest.TestCase):
    def test_a_code_block_inside_a_step_is_found_in_order_with_its_line_number(self) -> None:
        text = ("# Title\n\nSummary.\n\n## Part\n\n```text\nfirst\n```\n\n1. Run it.\n\n   ```bash\n   forgecommand status\n   ```\n\n"
                "2. Then stop.\n\n```text\nlast\n```\n")
        blocks, _notes, findings = read_blocks("docs/guides/example.md", text, {"docs/guides/example.md": "example"})
        self.assertEqual(findings, [])
        self.assertEqual([(b.language, b.text, b.line) for b in blocks], [("text", "first", 7), ("bash", "forgecommand status", 13), ("text", "last", 19)])


def _current_slugs(text: str) -> set[str]:
    """Every heading id of a guide as the reader derives it: heading slug, -1, -2 on repeats over all headings (title included), code fences skipped."""
    slugs: set[str] = set()
    seen: dict[str, int] = {}
    fenced = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
        match = None if fenced else re.match(r"^#{1,6}[ \t]+(.*?)[ \t]*$", line)
        if match:
            base = user_docs.heading_slug(match.group(1).replace("`", "").replace("*", ""))
            count = seen.get(base, 0)
            seen[base] = count + 1
            slugs.add(base if count == 0 else f"{base}-{count}")
    return slugs


class CoverageChecklistTests(unittest.TestCase):
    def test_coverage_checklist_names_real_sections(self) -> None:
        missing: list[str] = []
        aliases = user_docs.read_aliases(ROOT)
        for task, references in COVERAGE_CHECKLIST:
            for reference in references:
                name, _, anchor = reference.partition("#")
                guide = ROOT / "docs" / "guides" / f"{name}.md"
                if not guide.is_file():
                    missing.append(f"{task}: docs/guides/{name}.md does not exist")
                elif anchor:
                    current = _current_slugs(guide.read_text(encoding="utf-8"))
                    moved = aliases.get(f"docs/guides/{name}.md", {}).get(anchor)      # (the checklist may still name an old id: it counts when the alias record sends it to a current heading)
                    if anchor not in current and moved not in current:
                        missing.append(f"{task}: docs/guides/{name}.md has no heading with the id {anchor}")
        self.assertEqual(missing, [], "the coverage checklist (contract D12) names a guide or section that does not exist; fix the guide, or the cell if the guide was renamed")

    def test_operations_readme_says_activation_leaves_the_pause_and_drain_switches_alone(self) -> None:
        text = (ROOT / "docs" / "operations" / "README.md").read_text(encoding="utf-8")
        for old in ("and stays paused and drained.", "The controller stays paused and drained."):
            self.assertNotIn(old, text)
        for new in ("the controller still re-verifies the plan and its current state. Activation does not change the pause or drain switches.",
                    "Activation leaves the pause and drain switches as they are."):
            self.assertIn(new, text)


if __name__ == "__main__":
    unittest.main()
