"""Bounded redaction and immutable references for read-only presentations."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .security import REDACTION_MARKER, SENSITIVE_KEY_FRAGMENTS, redact_text, secret_flag, sensitive_key, value_is_secret  # noqa: F401  (re-exported)


def _cut(value: str, maximum: int) -> str:
    """Truncate redacted text without splitting a redaction marker."""
    if len(value) <= maximum:
        return value
    cut = value[:maximum]
    start = cut.rfind("[")
    if start != -1 and value.startswith(REDACTION_MARKER, start) and start + len(REDACTION_MARKER) > maximum:
        cut = cut[:start]
    return cut + "[truncated]"


def bounded_redacted(
    value: Any,
    *,
    depth: int = 0,
    maximum_depth: int = 5,
    maximum_items: int = 100,
    maximum_string: int = 1000,
) -> Any:
    """Return display-safe evidence without claiming omitted data is absent."""
    if depth > maximum_depth:
        return "[depth-limited]"
    if isinstance(value, dict):
        return {
            _cut(redact_text(str(key)), maximum_string):
            REDACTION_MARKER if sensitive_key(key) or (isinstance(item, str) and value_is_secret(key, item)) else bounded_redacted(
                item, depth=depth + 1, maximum_depth=maximum_depth,
                maximum_items=maximum_items, maximum_string=maximum_string,
            )
            for key, item in list(value.items())[:maximum_items]
        }
    if isinstance(value, (list, tuple)):
        items = list(value[:maximum_items])
        # An argument list (argv): the word after a secret flag (``--password VALUE``) is the secret.
        return [
            REDACTION_MARKER if index and isinstance(item, str) and isinstance(items[index - 1], str) and secret_flag(items[index - 1]) else bounded_redacted(
                item, depth=depth + 1, maximum_depth=maximum_depth,
                maximum_items=maximum_items, maximum_string=maximum_string,
            )
            for index, item in enumerate(items)
        ]
    if isinstance(value, str):
        # Redact the whole string first so a cut can never leave a partial secret.
        return _cut(redact_text(value), maximum_string)
    return value


def safe_text(value: Any) -> dict[str, Any] | None:
    """Present free prose (operator text, failure reasons) as bounded, non-authoritative evidence: digest and size, never the text."""
    if value is None:
        return None
    encoded = str(value).encode("utf-8")
    # Free prose is never safe presentation authority: even a nested opaque
    # secret has no reliable marker.  Keep a stable explicit omission instead.
    return {"sha256": hashlib.sha256(encoded).hexdigest(), "byte_count": len(encoded),
            "preview": "[operator text omitted]", "preview_truncated": len(encoded) > 500,
            "redactions_applied": True}


def json_or_none(value: str | None) -> Any:
    if value is None:
        return None
    try:
        return bounded_redacted(json.loads(value))
    except (TypeError, ValueError):
        return None


def immutable_artifact_reference(
    value: str | None,
    *,
    storage: str,
    record_type: str,
    record_id: str,
) -> dict[str, Any] | None:
    if value is None:
        return None
    encoded = value.encode("utf-8")
    return {
        "storage": storage,
        "record_type": record_type,
        "record_id": record_id,
        "sha256": hashlib.sha256(encoded).hexdigest(),
        "byte_count": len(encoded),
    }
