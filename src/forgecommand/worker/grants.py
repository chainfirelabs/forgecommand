"""FC-44f: the facts of this machine's own telemetry grant, as the controller's reply to a report carries them.

The reply may hold ``grants``: a list of at most one item (a machine has one open grant), left out when the machine has none.  An item is exactly the protocol's
``telemetryGrantFacts``: a name, the model identity, the served model id, the two limits, the port and the time the grant ends.  There is no address in it: the model server's
host is the one this machine already knows.  What arrives is untrusted, so this parser refuses an unknown or missing field, a wrong type, a value out of range and an over-long
string, with the same rules for the fields it shares with a ``worker.json`` endpoint.  It only reads; it writes nothing.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping

from ..errors import ConfigurationError
from .config import _NAME

MAX_GRANTS = 1
MAX_TEXT = 500
MAX_LIMIT = 100_000_000
_FIELDS = ("name", "model_identity", "served_model_id", "context_capacity", "max_output_tokens", "port", "expires_at")
_STAMP = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$")


@dataclass(frozen=True)
class GrantFacts:
    """What the controller says about the endpoint its grant for this machine names (the controller's configuration, not a measurement)."""

    name: str
    model_identity: str
    served_model_id: str
    context_capacity: int
    max_output_tokens: int
    port: int
    expires_at: str

    @classmethod
    def from_object(cls, value: Any) -> "GrantFacts":
        if not isinstance(value, dict):
            raise ConfigurationError("each grant in the controller's answer must be an object")
        extra, missing = sorted(set(value) - set(_FIELDS)), sorted(set(_FIELDS) - set(value))
        if extra or missing:
            raise ConfigurationError("a grant in the controller's answer needs exactly " + ", ".join(_FIELDS)
                                     + (f" (unknown: {', '.join(map(str, extra))})" if extra else "") + (f" (missing: {', '.join(missing)})" if missing else ""))
        if not isinstance(value["name"], str) or _NAME.fullmatch(value["name"]) is None:
            raise ConfigurationError("a grant's endpoint name is letters, digits and . _ : @ - (at most 128 characters)")
        for key in ("model_identity", "served_model_id"):
            if not isinstance(value[key], str) or not value[key].strip() or len(value[key]) > MAX_TEXT:
                raise ConfigurationError(f"a grant's {key} must be short text")
        for key in ("context_capacity", "max_output_tokens"):
            if isinstance(value[key], bool) or not isinstance(value[key], int) or not 1 <= value[key] <= MAX_LIMIT:
                raise ConfigurationError(f"a grant's {key} must be a positive whole number")
        if isinstance(value["port"], bool) or not isinstance(value["port"], int) or not 1 <= value["port"] <= 65535:
            raise ConfigurationError("a grant's port must be a whole number from 1 to 65535")
        stamp = value["expires_at"]
        if not isinstance(stamp, str) or len(stamp) > 40 or _STAMP.fullmatch(stamp) is None:
            raise ConfigurationError("a grant's expires_at must be a date and time with a zone")
        try:
            datetime.fromisoformat(stamp)
        except ValueError as exc:
            raise ConfigurationError("a grant's expires_at must be a date and time with a zone") from exc
        return cls(**{key: value[key] for key in _FIELDS})


def parse_grants(answer: Any) -> tuple[GrantFacts, ...]:
    """The grants in a controller's answer to a report: none when the answer has no ``grants`` (or an empty list), else the checked items; anything malformed is refused whole."""
    if not isinstance(answer, Mapping):
        raise ConfigurationError("the controller's answer must be an object")
    if "grants" not in answer:
        return ()
    items = answer["grants"]
    if not isinstance(items, list) or len(items) > MAX_GRANTS:
        raise ConfigurationError(f"the controller's grants must be a list of at most {MAX_GRANTS}")
    return tuple(GrantFacts.from_object(item) for item in items)
