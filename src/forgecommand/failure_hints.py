"""Plain-language remediation for failure classes, with optional operator-configured provider and endpoint hints (F-027).

The class-level text is generic and names no vendor.  Provider- or endpoint-specific advice is data: an operator may list it
in ``config/provider-hints.json`` (absent file means class-level advice only).  Hints are display text only; they never
change a retry decision, a policy, or any authority.  A damaged hints file is reported and ignored, so a trace still works.

Hints file shape (schema 1.0)::

    {"schema_version": "1.0", "hints": [
      {"endpoint_id": "...", "provider": "...", "failure_classes": ["AUTHENTICATION_UNAVAILABLE"], "hint": "text"}]}

Each hint names an ``endpoint_id``, a ``provider``, or both (both must then match).  ``failure_classes`` is optional; without
it the hint applies to every class.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import ConfigurationError
from .failures import FailureClass

HINTS_RELATIVE_PATH = Path("config") / "provider-hints.json"
HINTS_SCHEMA_VERSION = "1.0"
MAX_HINT_BYTES = 65536
MAX_HINTS = 64
MAX_HINT_TEXT = 500

CLASS_REMEDIATION: dict[str, str] = {
    "AUTHENTICATION_UNAVAILABLE": (
        "The worker or provider could not authenticate, so no work was done with it. Check that the credential or sign-in the "
        "endpoint needs is present and unexpired on the machine that runs the worker, then refresh capabilities and retry."),
    "PROVIDER_RATE_LIMIT": "The provider is limiting requests. Wait for the limit to reset or move the work to another capability, then retry.",
    "NETWORK_UNAVAILABLE": "The network path to the provider or machine was unavailable. Check connectivity, then retry.",
    "UNAVAILABLE_INFERENCE_ENDPOINT": "The inference endpoint did not answer. Check that it is running and reachable (`forgecommand endpoint probe`), then retry.",
    "UNAVAILABLE_RUNTIME": "The worker runtime was unavailable. Check `forgecommand doctor`, then retry.",
    "TIMEOUT": "The step exceeded its time limit. Check the endpoint's load, then retry.",
}


@dataclass(frozen=True)
class ProviderHint:
    endpoint_id: str | None
    provider: str | None
    failure_classes: frozenset[str]
    text: str

    def matches(self, failure_class: str, endpoint_id: str | None, provider: str | None) -> bool:
        if self.failure_classes and failure_class not in self.failure_classes:
            return False
        if self.endpoint_id is not None and self.endpoint_id != endpoint_id:
            return False
        return self.provider is None or self.provider == provider


def _text(value: Any, name: str, *, limit: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit or any(ord(char) < 32 and char not in "\n" for char in value):
        raise ConfigurationError(f"provider hint {name} must be non-empty text of at most {limit} characters without control characters")
    return value.strip()


def parse_hints(body: Any) -> tuple[ProviderHint, ...]:
    if not isinstance(body, dict) or set(body) != {"schema_version", "hints"} or body["schema_version"] != HINTS_SCHEMA_VERSION:
        raise ConfigurationError(f'config/provider-hints.json must be an object with exactly "schema_version": "{HINTS_SCHEMA_VERSION}" and "hints"')
    items = body["hints"]
    if not isinstance(items, list) or len(items) > MAX_HINTS:
        raise ConfigurationError(f"provider hints must be a list of at most {MAX_HINTS} entries")
    known = {item.value for item in FailureClass}
    hints: list[ProviderHint] = []
    for item in items:
        if not isinstance(item, dict) or not set(item) <= {"endpoint_id", "provider", "failure_classes", "hint"} or "hint" not in item:
            raise ConfigurationError("each provider hint needs a hint and may only add endpoint_id, provider, and failure_classes")
        endpoint_id = _text(item["endpoint_id"], "endpoint_id", limit=128) if "endpoint_id" in item else None
        provider = _text(item["provider"], "provider", limit=128) if "provider" in item else None
        if endpoint_id is None and provider is None:
            raise ConfigurationError("each provider hint must name an endpoint_id or a provider")
        classes = item.get("failure_classes", [])
        if not isinstance(classes, list) or any(value not in known for value in classes):
            raise ConfigurationError("provider hint failure_classes must be known failure class names")
        hints.append(ProviderHint(endpoint_id, provider, frozenset(classes), _text(item["hint"], "hint", limit=MAX_HINT_TEXT)))
    return tuple(hints)


def load_hints(root: str | Path | None) -> tuple[tuple[ProviderHint, ...], str | None]:
    """(hints, problem).  A missing file is no hints; a damaged one is no hints plus a plain-language problem."""
    if root is None:
        return (), None
    path = Path(root) / HINTS_RELATIVE_PATH
    try:
        if not path.exists():
            return (), None
        if path.stat().st_size > MAX_HINT_BYTES:
            raise ConfigurationError(f"{HINTS_RELATIVE_PATH} is larger than {MAX_HINT_BYTES} bytes")
        return parse_hints(json.loads(path.read_text(encoding="utf-8"))), None
    except (OSError, ValueError, ConfigurationError) as exc:
        return (), f"{HINTS_RELATIVE_PATH} was ignored, so only general advice is shown: {str(exc)[:300]}. Fix or remove the file."


def remediation_for(failure_class: str, hints: tuple[ProviderHint, ...] = (), *, endpoint_id: str | None = None, provider: str | None = None) -> dict[str, Any]:
    """General advice for the class plus every configured hint that matches this endpoint or provider."""
    return {
        "failure_class": failure_class,
        "general": CLASS_REMEDIATION.get(failure_class),
        "provider_specific": [hint.text for hint in hints if hint.matches(failure_class, endpoint_id, provider)][:5],
        "endpoint_id": endpoint_id, "provider": provider,
    }
