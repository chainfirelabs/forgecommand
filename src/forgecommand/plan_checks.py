"""Can the sandbox run this plan's checks?  (Stage 16g, D-031, finding F-051.)

A plan's required checks are validated while it is being planned, before a person is asked to confirm it, with exactly the rules
dispatch applies (``runtime.acp.validate_required_check``, which uses ``CommandPolicy``).  Planning and dispatch therefore cannot
disagree: a plan that is shown as runnable is runnable, and a plan whose check the sandbox refuses is never put in front of a person.

Pure: text in, verdicts and plain sentences out.  Nothing here reads state, touches a repository or calls a model.

The controller repairs only what is mechanical and meaning-preserving, and says so: a leading ``python`` becomes ``python3`` and
``env ... python`` becomes ``env ... python3``.  Every other character of the check stays exactly as written; nothing is added,
removed or reordered.  Anything else the sandbox cannot run is a plan defect that goes back to the planner (or to a person).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Mapping

from .errors import ConductorError, ValidationFailure

# What the sandbox can run as a required check, in words a planner prompt and a person can both read.  Keep in step with
# ``CommandPolicy._python`` / ``_env`` (the tests compare this list with what the policy really accepts).
ALLOWED_CHECK_FORMS: tuple[str, ...] = (
    "python3 -m unittest discover -s tests",
    "python3 -m unittest discover -s tests -q",
    "python3 -m unittest tests/test_example.py  (named test files or test modules)",
    "python3 -m py_compile path/to/file.py  (named files in the repository)",
    "python3 -m compileall -q path",
    "env PYTHONPATH=src python3 -m unittest discover -s tests  (a relative PYTHONPATH, then python3)",
)
ALLOWED_CHECK_EXAMPLE = "check with python3 -m py_compile"
MAX_REPLANS = 2

_PYTHON = re.compile(r"^python(?=\s)")
_ENV_PYTHON = re.compile(r"^(env(?:\s+[A-Za-z_][A-Za-z0-9_]*=\S*)*\s+)python(?=\s|$)")


# Wording of the command policy's refusals of a required check, so a dispatch failure recorded before this stage (or by a race) is still
# recognised as a plan defect from the controller's own audit text.
_POLICY_REFUSAL_PHRASES = (
    "terminal executable is not in the", "terminal command is not an immutable supported required check",
    "terminal arguments contain unsupported shell syntax", "env command is not an exact allowed required check",
    "PYTHONPATH must be a relative path", "ACP required check is not eligible", "ACP terminal command",
)


def is_policy_refusal(text: str) -> bool:
    return isinstance(text, str) and any(phrase in text for phrase in _POLICY_REFUSAL_PHRASES)


def normalise_check(check: str) -> str:
    """The recorded mechanical normalisation: ``python`` to ``python3`` and ``env ... python`` to ``env ... python3``; else unchanged."""
    if not isinstance(check, str):
        return check
    if _PYTHON.match(check):
        return "python3" + check[len("python"):]
    match = _ENV_PYTHON.match(check)
    if match:
        return match.group(1) + "python3" + check[match.end():]
    return check


def problem_with(check: str) -> str | None:
    """None when the sandbox can run this check as written; otherwise a short plain reason."""
    from .runtime.acp import validate_required_check
    try:
        validate_required_check(check)
    except (ConductorError, ValidationFailure, ValueError) as exc:
        return str(exc)[:200]
    return None


@dataclass(frozen=True)
class CheckVerdict:
    original: str
    final: str          # the check as it must run (normalised when the only difference was mechanical)
    normalised: bool
    problem: str | None  # None when ``final`` can run

    @property
    def runnable(self) -> bool:
        return self.problem is None


def assess(check: str) -> CheckVerdict:
    """Can this check run, with or without the mechanical fix?  A check that runs as written is never rewritten."""
    if problem_with(check) is None:
        return CheckVerdict(check, check, False, None)
    fixed = normalise_check(check)
    if fixed != check and problem_with(fixed) is None:
        return CheckVerdict(check, fixed, True, None)
    return CheckVerdict(check, check, False, problem_with(check) or "the sandbox cannot run it")


def assess_all(checks: Iterable[str]) -> list[CheckVerdict]:
    seen: dict[str, CheckVerdict] = {}
    for check in checks:
        if check not in seen:
            seen[check] = assess(check)
    return list(seen.values())


def allowed_words() -> str:
    return "; ".join(ALLOWED_CHECK_FORMS)


def feedback_for(rejected: Iterable[CheckVerdict]) -> str:
    """What the planner is told when checks cannot run: the exact rejected commands and what the sandbox can run."""
    refused = "; ".join(f"`{item.original[:200]}`" for item in rejected)
    return (f"These required checks cannot run in the sandbox: {refused}. Plan again with the same goal, using only checks of these forms: "
            f"{allowed_words()}. Do not use any other program as a check.")


def explanation(rejected: Iterable[CheckVerdict]) -> str:
    """The plain explanation a person gets when a plan still cannot run after the allowed re-plans."""
    names = ", ".join(f"`{item.original[:120]}`" for item in rejected)
    return (f"The plan needed to run {names}, which this sandbox does not provide, even after the planner was asked again. Nothing was started. "
            f"Ask again with directions about how to check the work, for example '{ALLOWED_CHECK_EXAMPLE}'. "
            f"The sandbox can run: {allowed_words()}.")


# F-077: a step that changes files must list at least one check, or even a perfect result is refused at verification (FR-36).
UNCHECKED_EXAMPLE = "python3 -m py_compile <file>"


def unchecked_steps(nodes: Iterable[object], *, allow_unchecked: bool) -> list[str]:
    """Titles of the steps that change files (every step has a write scope) yet list no check; empty when the deployment accepts unchecked results.

    ``nodes`` are plan nodes (anything with ``node_id``, ``title``, ``write_scope`` and ``checks``).  A check that cannot run is judged
    first, by ``assess``; this only looks for steps with nothing to run at all.
    """
    if allow_unchecked:
        return []
    return [str(getattr(node, "title", None) or getattr(node, "node_id", "?")).strip()[:120] for node in nodes
            if getattr(node, "write_scope", ()) and not getattr(node, "checks", ())]


def unchecked_feedback(titles: Iterable[str]) -> str:
    """What the planner is told when a step that changes files lists no check."""
    names = "; ".join(f"`{title}`" for title in titles)
    return (f"These steps change files but list no check: {names}. A step with no check can never be accepted. Plan again with the same goal, "
            f"giving every step that changes files at least one check of these forms: {allowed_words()}. For example `{UNCHECKED_EXAMPLE}`.")


def unchecked_explanation(titles: Iterable[str]) -> str:
    """The plain explanation a person gets when the plan still has a step with no check after the allowed re-plans."""
    names = ", ".join(f"`{title}`" for title in titles)
    return (f"The plan has a step that changes files but names no way to check it ({names}), even after the planner was asked again, so its result "
            f"could never be accepted. Nothing was started. Ask again with directions about how to check the work, for example "
            f"'{ALLOWED_CHECK_EXAMPLE}'. The sandbox can run: {allowed_words()}.")


def plan_check_map(brief_checks: Iterable[str], node_checks: Iterable[Iterable[str]]) -> dict[str, CheckVerdict]:
    """Every distinct check in a plan (brief and nodes) mapped to its verdict."""
    every = [*brief_checks]
    for checks in node_checks:
        every.extend(checks)
    return {verdict.original: verdict for verdict in assess_all(every)}


def rewrite(checks: Iterable[str], verdicts: Mapping[str, CheckVerdict]) -> list[str]:
    """The checks with each normalisable one replaced by its normalised form (order kept, duplicates removed)."""
    out: list[str] = []
    for check in checks:
        final = verdicts[check].final if check in verdicts else check
        if final not in out:
            out.append(final)
    return out


def normalisation_notes(verdicts: Mapping[str, CheckVerdict]) -> list[dict[str, str]]:
    return [{"kind": "CHECK_NORMALISED", "from": item.original[:300], "to": item.final[:300]} for item in verdicts.values() if item.normalised]


def note_words(note: Mapping[str, str]) -> str:
    if note.get("kind") == "CHECK_NORMALISED":
        return (f"The controller changed the check `{note['from']}` to `{note['to']}` because the sandbox only runs python3. "
                "Nothing else about the check changed.")
    if note.get("kind") == "REPLANNED":
        return f"The planner was asked again ({note.get('round', '?')} of {MAX_REPLANS} allowed) because some checks could not run or were missing: {note.get('detail', '')}"
    return str(note.get("detail") or "")
