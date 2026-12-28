"""The store-free half of the approved skill commands (FC-23.1, D-070).

The agent runtime's command policy (``runtime.acp``) needs a few pure facts about an approved skill script: how an argument vector is matched against an approved shape, where the controller's
verified copy is bound inside the sandbox, what the isolated interpreter is given, how a frozen packet's commands are read back, and how a temporary copy is discarded.  They live here, in a module
that imports nothing from the skill store, the settings, the documents or the registry, so that ``import forgecommand.runtime.acp`` never loads the store (a structural rule the tests keep, transitively).
``skill_commands`` (the approval record, which does use the store) re-exports every name here.

No model, provider or product name appears here.
"""
from __future__ import annotations

import os
import re
import stat
from typing import Any, Iterable, Mapping

from .errors import ValidationFailure

PATH_PLACEHOLDER = "{path}"
INTERPRETERS = ("python3",)
MAX_TEMPLATES = 8
MAX_ELEMENTS = 16
MAX_LITERAL_CHARS = 200
SKILLS_FOLDER = ".forgecommand/skills"                                # (where a skill's files are placed in the working copy; pinned equal to ``documents.SKILL_PATH`` by a test)
SANDBOX_ROOT = "/opt/skill-assets"                                    # (where the controller's verified copy of a script is bound, read-only, inside the command sandbox)
EXECUTED_PREFIX = ("-I", "-B")                                        # (the interpreter's isolated, no-bytecode mode: the arguments after the interpreter path)
DISALLOWED_ARGUMENT_TEXT = frozenset(";&|<>`$\\\n\r\x00")             # (the characters the command policy refuses in an argument; pinned equal to ``runtime.acp`` by a test)
ENTRY_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}$")
DIGEST = re.compile(r"^[0-9a-f]{64}$")
APPROVAL_ID = re.compile(r"^[0-9a-f]{16}$")
ASSET_PATH = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*)*$")      # (plain names only: a script path is typed by an agent as one argument)
OPTION = re.compile(r"^--[a-z][a-z0-9-]{0,40}(?:=[A-Za-z0-9_.,:/+@=-]{0,120})?$")
SAFE_PATH = re.compile(r"^(?:[A-Za-z0-9_][A-Za-z0-9_.-]*/)*[A-Za-z0-9_][A-Za-z0-9_.-]*$")      # (a `{path}`: relative, plain names, every part starts with a letter, digit or `_` (never `-`, so no part reads as an option; never `.`, so no `..`, no `.git`))


def literal_problem(text: Any) -> str | None:
    """Why this is not an allowed literal element of an argument shape, or ``None`` (the checks that need no secret scan; ``skill_commands.literal_problem`` adds that)."""
    if not isinstance(text, str) or not text:
        return "it is empty or not text"
    if len(text) > MAX_LITERAL_CHARS:
        return f"it is longer than {MAX_LITERAL_CHARS} characters"
    if any(char in DISALLOWED_ARGUMENT_TEXT for char in text) or any(ord(char) < 32 or ord(char) == 127 for char in text):
        return "it holds a character the command policy refuses (; & | < > ` $ \\ or a control character)"
    if text == PATH_PLACEHOLDER:
        return None
    if "{" in text or "}" in text:
        return "the only braces allowed are the placeholder {path} on its own"
    if text.startswith("-") and not OPTION.fullmatch(text):
        return "an option must look like --name or --name=value with plain characters"
    value = text.split("=", 1)[1] if text.startswith("--") and "=" in text else text
    if value.startswith("/") or ".." in value.split("/"):
        return "it is an absolute path or climbs out of the working copy with `..` (a literal may not name a place outside it; use {path} for a file in it)"
    return None


def safe_path(text: Any) -> bool:
    """Whether a request's argument may stand for ``{path}``: one relative path of plain names inside the working copy (no absolute path, no ``..``, no hidden part, and no part that starts with ``-``)."""
    return isinstance(text, str) and len(text) <= 200 and bool(SAFE_PATH.fullmatch(text)) and ".." not in text


def template_matches(template: Iterable[str], arguments: Iterable[str]) -> bool:
    """Whether an argument vector matches one template element by element: the same length, each literal equal, each ``{path}`` a safe path."""
    want, got = list(template), list(arguments)
    if len(want) != len(got):
        return False
    return all(safe_path(actual) if expected == PATH_PLACEHOLDER else expected == actual for expected, actual in zip(want, got))


def any_template_matches(templates: Iterable[Iterable[str]], arguments: Iterable[str]) -> bool:
    arguments = list(arguments)
    return any(template_matches(template, arguments) for template in templates)


def describe_template(template: Iterable[str]) -> str:
    items = list(template)
    return " ".join(items) if items else "(no arguments)"


def sandbox_path(skill_id: str, asset: str) -> str:
    """Where the controller's verified copy of a script is bound inside the command sandbox."""
    return f"{SANDBOX_ROOT}/{skill_id}/{asset}"


def request_form(skill_id: str, asset: str) -> str:
    """The path an agent types: the script as placed in its working copy."""
    return f"{SKILLS_FOLDER}/{skill_id}/{asset}"


def discard(paths: Any) -> None:
    """Remove temporary files (each only if it is still a plain file); never raises, because the command's outcome must not depend on cleanup."""
    for item in paths or ():
        try:
            if stat.S_ISREG(os.lstat(item).st_mode):
                os.unlink(item)
        except OSError:
            pass


def _frozen_templates(raw: Any) -> list[list[str]]:
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_TEMPLATES:
        raise ValueError("templates")
    out = []
    for template in raw:
        if not isinstance(template, list) or len(template) > MAX_ELEMENTS or any(literal_problem(item) is not None for item in template):
            raise ValueError("template")
        out.append(list(template))
    return out


def from_capabilities(capabilities: Any) -> tuple[dict[str, Any], ...]:
    """The commands a packet's ``capabilities`` block carries, flattened and re-checked, as the command policy takes them: ``skill``, ``package_digest``, ``approval``, ``asset``, ``asset_digest``,
    ``interpreter`` and ``arguments`` (a list of shapes).  A block with no commands gives none.  Raises ``ValidationFailure`` for a block that cannot be read (the packet is the controller's own
    record, so a damaged one is never partly trusted)."""
    if not isinstance(capabilities, Mapping):
        return ()
    skills = capabilities.get("skills")
    if not isinstance(skills, list):
        return ()
    flat: list[dict[str, Any]] = []
    for skill in skills:
        commands = skill.get("commands") if isinstance(skill, Mapping) else None
        if commands is None:
            continue
        try:
            if not isinstance(commands, list) or not isinstance(skill.get("id"), str) or not ENTRY_ID.fullmatch(skill["id"]) or not isinstance(skill.get("digest"), str) or not DIGEST.fullmatch(skill["digest"]):
                raise ValueError("shape")
            for item in commands:
                if not isinstance(item, Mapping) or set(item) != {"approval", "asset", "asset_digest", "interpreter", "arguments"}:
                    raise ValueError("fields")
                templates = _frozen_templates(item["arguments"])
                if (not isinstance(item["approval"], str) or not APPROVAL_ID.fullmatch(item["approval"]) or not isinstance(item["asset"], str) or not ASSET_PATH.fullmatch(item["asset"])
                        or not isinstance(item["asset_digest"], str) or not DIGEST.fullmatch(item["asset_digest"]) or item["interpreter"] not in INTERPRETERS):
                    raise ValueError("values")
                flat.append({"skill": skill["id"], "package_digest": skill["digest"], "approval": item["approval"], "asset": item["asset"], "asset_digest": item["asset_digest"],
                             "interpreter": item["interpreter"], "arguments": templates})
        except ValueError:
            raise ValidationFailure("the task packet's list of approved skill commands cannot be read") from None
    return tuple(flat)
