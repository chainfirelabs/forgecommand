"""A bounded, redacted account of why one agent tool call failed (issue 189).

The route evidence keeps it beside the fixed failure category: the exit code, the last lines of the tool's error output, how long its answer was, and the name of the
plan check that refused the answer.  It never holds the request text and never a secret: the error output goes through ``redact_text``, a line that repeats the
request is dropped, and every part has a fixed bound.
"""
from __future__ import annotations

import re
from typing import Any, Mapping

from .security import redact_text

TAIL_LINES = 20
TAIL_CHARS = 2048
CHECK_CHARS = 60
LEFT_OUT = "[a line that repeated the request was left out]"
_CHECK = re.compile(r"\[([A-Z][A-Z0-9_]{2,50})\]")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_SAMPLE = 40
_STEP = 20
_MAX_SAMPLES = 200


def plan_check_of(words: str | None) -> str | None:
    """The plan check an error names in square brackets (``[PLAN_SHAPE_INVALID]``), if it names one."""
    found = _CHECK.findall(words or "")
    return found[-1][:CHECK_CHARS] if found else None


def _samples(request_text: str | None) -> list[str]:
    text = " ".join((request_text or "").split())
    if len(text) < _SAMPLE:
        return [text] if len(text) >= 12 else []
    return [text[start:start + _SAMPLE] for start in range(0, len(text) - _SAMPLE + 1, _STEP)][:_MAX_SAMPLES]


def error_tail(error_output: str | bytes | None, *, request_text: str | None = None) -> str:
    """The last 20 lines of an error output, redacted, without any line that repeats the request, at most 2048 characters (the end is kept)."""
    if isinstance(error_output, bytes):
        error_output = error_output.decode("utf-8", errors="replace")
    lines = _CONTROL.sub(" ", error_output or "").splitlines()[-TAIL_LINES:]
    samples = _samples(request_text)
    kept = []
    for line in lines:
        flat = " ".join(line.split())
        kept.append(LEFT_OUT if samples and any(sample in flat for sample in samples) else redact_text(line.rstrip()))
    text = "\n".join(kept).strip("\n")
    return text[-TAIL_CHARS:]


def failure_detail(*, exit_code: int | None = None, error_output: str | bytes | None = None, output_chars: int | None = None, check: str | None = None,
                   request_text: str | None = None) -> dict[str, Any]:
    """The detail to keep: only the parts that are known, each bounded."""
    out: dict[str, Any] = {}
    if isinstance(exit_code, int) and not isinstance(exit_code, bool) and -256 <= exit_code <= 255:
        out["exit_code"] = exit_code
    tail = error_tail(error_output, request_text=request_text)
    if tail:
        out["error_tail"] = tail
    if isinstance(output_chars, int) and not isinstance(output_chars, bool) and output_chars >= 0:
        out["output_chars"] = output_chars
    if check:
        out["check"] = str(check)[:CHECK_CHARS]
    return out


def clean_detail(value: Any) -> dict[str, Any] | None:
    """A detail read back from an error or from stored evidence, kept only if it has the known parts and their bounds."""
    if not isinstance(value, Mapping):
        return None
    out = failure_detail(exit_code=value.get("exit_code"), output_chars=value.get("output_chars"),
                         check=value.get("check") if isinstance(value.get("check"), str) else None)
    tail = value.get("error_tail")
    if isinstance(tail, str) and tail:
        out["error_tail"] = redact_text(tail[-TAIL_CHARS:])[-TAIL_CHARS:]
    return out or None
