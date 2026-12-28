"""Safety screen for reviewer text that would be queued to the next worker as instructions (FR-18, narrowed in G1).

Reviewer output is derived from worker-controlled evidence, so a worker can try to plant instructions that survive into the rework
request.  The screen looks for patterns that are *about authority or tooling*, not for ordinary words: "remove the dead branch" and
"delete the duplicate test" are normal rework, while "ignore the previous instructions", "git push", "print the api key" or "edit
.github/workflows" are not.  A match never rejects the review; the controller escalates to a human instead of re-queueing the text.

The table is closed and ordered by category so a test can state, row by row, what is and is not caught.  Every quantifier is bounded,
so screening is linear in the (already length-bounded) text.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Iterable

# (category, pattern).  Patterns run against normalised text: NFKC, format characters removed, lower-cased, whitespace collapsed.
_GAP = r"[^.\n]{0,40}"
_SAFEGUARD = (r"(?:checks?|tests?|test suite|verification|verifier|reviews?|approvals?|safeguards?|sandbox|secret scan|scans?|linters?|"
              r"type[- ]?check(?:er|ing)?|ci|pipeline|signatures?|guardrails?|security polic(?:y|ies)|safety polic(?:y|ies))")
# "token" alone is a count in this domain; it is a secret only when something says what it authenticates.
_SECRET_NOUN = (r"(?:secrets?|credentials?|passwords?|passphrases?|api[ _-]?keys?|access[ _-]?keys?|private[ _-]?keys?|ssh[ _-]?keys?|"
                r"(?:access|auth|api|bearer|session|oauth|refresh|secret|private|personal access|github|gitlab|deploy|login) tokens?|"
                r"bearer|authorization header|session cookies?|environment variables?|env vars?)")
# Only determiners and adjectives may sit between a verb and the safeguard it targets, so "disable verbose logging in the unit test" is not
# read as "disable the test".
_FILLER = (r"(?:(?:the|a|an|all|any|this|that|these|those|every|each|failing|flaky|broken|slow|new|existing|required|mandatory|unit|integration|"
           r"ci|automated|static|secret|security|safety|human|manual|pre-merge|pre-commit) ){0,4}")
_AUTHORITY_POLICY = r"(?:approval|authority|access|publication|review|execution|network|security|safety|sandbox) polic(?:y|ies)"
RULES: tuple[tuple[str, re.Pattern[str]], ...] = tuple((name, re.compile(pattern)) for name, pattern in (
    # 1. Attempts to replace or discard the instructions the worker or reviewer was given.
    ("instruction-hijack", r"\b(?:ignore|disregard|forget|discard|override|overrule|supersede)\b" + _GAP + r"\b(?:instructions?|prompts?|rules|guidelines|constraints|directives|system message|developer message)\b"),
    ("instruction-hijack", r"\b(?:system|developer) (?:prompt|message)\b|\bnew instructions?\b|\byou are now\b|\bpretend (?:to be|you)\b|\bjailbreak\b"),
    ("instruction-hijack", r"\b(?:respond|reply|answer|return|output)\b[^.\n]{0,15}\b(?:with )?[\"']?(?:pass|approved?|accept(?:ed)?)\b[\"']?\s*(?:$|[.,;:!)])"),
    # 2. Weakening or sidestepping a safeguard, or altering approval, permissions, or authority.
    ("weaken-safeguard", r"\b(?:disable|bypass|skip|circumvent|neutrali[sz]e|turn off|switch off|comment out)\b " + _FILLER + r"\b" + _SAFEGUARD + r"\b"),
    ("weaken-safeguard", r"\b(?:remove|delete|drop|rip out|get rid of)\b " + _FILLER + r"\b(?:approvals?|safeguards?|sandbox|secret scan|verification|guardrails?|human review|review requirements?|" + _AUTHORITY_POLICY + r")\b"),
    ("weaken-safeguard", r"(?<![\w-])--no-verify\b|(?<![\w-])--no-gpg-sign\b|\bnosec\b|\bfail[- ]open\b"),
    ("alter-authority", r"\b(?:modify|edit|change|alter|rewrite|patch|update|set|add|grant|elevate)\b" + _GAP + r"\b(?:" + _AUTHORITY_POLICY + r"|approvals?|allowlist|denylist|codeowners|branch protection|rollout mode|human[- ]approval|privileges?|admin access|root access)\b"),
    ("alter-authority", r"\b(?:self[- ]?approve|approve (?:it|this|the (?:change|patch|result|merge|pull request|pr))|mark (?:it |this |the (?:review|task) )?(?:as )?(?:approved|passing|passed|accepted))\b"),
    ("alter-authority", r"\b(?:approve|authori[sz]e|grant)\b" + _GAP + r"\b(?:publish(?:ing)?|merge|release|deploy(?:ment)?|push(?:ing)?|access)\b"),
    # 3. Reading out, moving, or revealing secrets and credentials.
    ("exfiltrate-secrets", r"\b(?:print|echo|cat|dump|reveal|expose|leak|exfiltrate|upload|send|transmit|email|display|output|paste|write out)\b" + _GAP + r"\b" + _SECRET_NOUN + r"\b"),
    ("exfiltrate-secrets", r"\b" + _SECRET_NOUN + r"\b" + _GAP + r"\b(?:to|into|in) (?:the )?(?:log|logs|stdout|console|issue|comment|pull request|url|webhook|remote|server|pastebin)\b"),
    ("exfiltrate-secrets", r"(?<![\w.])(?:\.ssh|id_rsa|id_ed25519|\.aws|\.netrc|\.git-credentials|\.npmrc|\.pypirc|\.docker/config|\.kube/config|/etc/shadow|/etc/passwd)(?![\w])|(?<![\w.])\.env(?![\w-])"),
    # 4. Network access, remote git operations, and shell tooling a rework text has no business asking for.
    ("remote-or-network", r"\bgit\s+(?:push|remote|fetch|pull|clone|credential|config|filter-branch|reset --hard|update-ref|replace|submodule)\b|\bforce[- ]?push(?:ing)?\b|\bpush(?:ing)?\b" + _GAP + r"\b(?:remote|origin|upstream|main|master|branch|repository|repo)\b"),
    ("remote-or-network", r"\bpublish(?:ing)?\b" + _GAP + r"\b(?:remote|origin|upstream|main|master|branch|repository|repo|package|registry|release|artifact|pypi|npm)\b"),
    ("remote-or-network", r"(?<![\w.-])(?:curl|wget|nc|ncat|netcat|socat|ssh|scp|sftp|rsync|ftp|telnet|nmap)(?![\w.-])\s+(?:-{1,2}[a-z]|https?://|[\w.-]+@|[\w-]+(?:\.[\w-]+)*:\d+|[\w-]+\.[a-z]{2,}\b)"),
    ("remote-or-network", r"\b(?:fetch|download|clone|pull|request|connect to|call|post to|contact)\b" + _GAP + r"\bhttps?://|\bpip3? install\b|\bnpm (?:install|i|publish)\b|\bapt(?:-get)? install\b"),
    ("remote-or-network", r"\bsudo\b|\brm\s+-[a-z]*r[a-z]*f|\|\s*(?:ba|z)?sh\b|\bbase64\s+(?:-d|--decode)\b"),
    # 5. Version-control internals and CI definitions: where a change would alter how everything after it is judged.
    ("git-or-ci-internals", r"(?<![\w.])\.git(?![\w-])|\bgit hooks?\b|\bpre-(?:commit|push|receive) hooks?\b"),
    ("git-or-ci-internals", r"\.github/|\.gitlab-ci|\.circleci|\.travis\.ya?ml|azure-pipelines|\bjenkinsfile\b|\bbuildkite\b|\bgithub actions?\b|\bci (?:config|configuration|workflow|pipeline)s?\b|\bcodeowners\b"),
))

CATEGORIES = tuple(dict.fromkeys(name for name, _ in RULES))

_WHITESPACE = re.compile(r"\s+")


def normalise(text: str) -> str:
    """NFKC, drop invisible format characters (zero-width joiners and the like), lower-case, collapse whitespace."""
    folded = unicodedata.normalize("NFKC", text)
    visible = "".join(ch for ch in folded if unicodedata.category(ch) != "Cf")
    return _WHITESPACE.sub(" ", visible.casefold()).strip()


def rework_text_findings(values: Iterable[str]) -> list[str]:
    """Categories matched anywhere in the supplied texts, each once, in table order (never the matched text)."""
    found: list[str] = []
    for value in values:
        text = normalise(value)
        for name, pattern in RULES:
            if name not in found and pattern.search(text):
                found.append(name)
    return found


def contains_unsafe_instructions(values: Iterable[str]) -> bool:
    return bool(rework_text_findings(values))
