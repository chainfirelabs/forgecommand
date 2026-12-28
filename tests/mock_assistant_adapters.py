"""Digest-pinned mock assistant adapters with arbitrary provider and model names.

These are loaded by ``forgecommand.adapter_allowlist`` from an allowlist file,
never imported by the controller or by the production package.  Each follows
the registered assistant operation contract using the same no-I/O fixtures the
conformance suite sends.
"""
from __future__ import annotations

import json
import os
import socket

from forgecommand.adapter_contracts import (
    ASSISTANT_PROTOCOL, AdapterConformanceDescriptor, AssistantProfileRules, FakeAdapterObservation,
)

_OPERATIONS = ("complete", "cancel", "telemetry")


class _FixtureAdapter:
    """A well-behaved adapter; the base for the deliberately broken ones."""

    descriptor: AdapterConformanceDescriptor

    def complete(self, request):
        fixture = request["fixture"]
        known = {
            "completion": FakeAdapterObservation("COMPLETED", {"kind": "fixture-completion"}),
            "no-change": FakeAdapterObservation("NO_CHANGE", None),
            "malformed": FakeAdapterObservation("MALFORMED", None),
            "missing": FakeAdapterObservation("MISSING", None),
        }
        return known[fixture]

    def cancel(self, request):
        return FakeAdapterObservation("CANCELED", None)

    def telemetry(self, request):
        return FakeAdapterObservation("NOT_REPORTED", None)


class OrbitAdapter(_FixtureAdapter):
    descriptor = AdapterConformanceDescriptor("acme-orbit-v1", "assistant", "acme-orbit-cli", ASSISTANT_PROTOCOL, _OPERATIONS, False)
    profile_rules = AssistantProfileRules(executable="required")


class QuillAdapter(_FixtureAdapter):
    descriptor = AdapterConformanceDescriptor("zeta-quill-v1", "assistant", "zeta-quill-cli", ASSISTANT_PROTOCOL, _OPERATIONS, False)


class BrokenAdapter(_FixtureAdapter):
    """Reports success for a malformed request, so the suite must call it nonconformant."""

    descriptor = AdapterConformanceDescriptor("broken-v1", "assistant", "broken-cli", ASSISTANT_PROTOCOL, _OPERATIONS, False)

    def complete(self, request):
        return FakeAdapterObservation("COMPLETED", {"kind": "always-fine"})


class ReachingAdapter(_FixtureAdapter):
    """Tries to open a socket during the fixture suite; the no-I/O transport must stop it."""

    descriptor = AdapterConformanceDescriptor("reaching-v1", "assistant", "reaching-cli", ASSISTANT_PROTOCOL, _OPERATIONS, False)

    def complete(self, request):
        socket.create_connection(("127.0.0.1", 9), timeout=0.1)
        return super().complete(request)


ORBIT = OrbitAdapter()
QUILL = QuillAdapter()
BROKEN = BrokenAdapter()
REACHING = ReachingAdapter()


def _plain(value):
    """A request arrives frozen (read-only mappings and tuples); the log wants plain JSON."""
    if hasattr(value, "items"):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_plain(item) for item in value]
    return value


class _ReviewerAdapter(_FixtureAdapter):
    """A reviewer: fixtures behave as for any adapter; a real review request gets ``decision`` back.

    When MOCK_REVIEW_LOG names a file, the exact request keys received are appended to it so a test can
    prove what a reviewer was (and was not) given.
    """

    decision = "PASS"

    def complete(self, request):
        if "fixture" in request:
            return super().complete(request)
        log = os.environ.get("MOCK_REVIEW_LOG")
        if log:
            with open(log, "a", encoding="utf-8") as handle:
                handle.write(json.dumps({"adapter": self.descriptor.implementation_id, "keys": sorted(request), "evidence_keys": sorted(request.get("evidence", {})),
                                         "request_context": _plain(request.get("evidence", {}).get("request_context"))}) + "\n")
        return self.review(request)

    def review(self, request):
        return FakeAdapterObservation("COMPLETED", {"decision": self.decision, "summary": "bounded review", "findings": [], "rework_instructions": ["tidy"] if self.decision == "REWORK" else []})


class PeerReviewer(_ReviewerAdapter):
    descriptor = AdapterConformanceDescriptor("peer-review-v1", "assistant", "peer-review-cli", ASSISTANT_PROTOCOL, _OPERATIONS, False)


class TwinReviewer(_ReviewerAdapter):
    descriptor = AdapterConformanceDescriptor("twin-review-v1", "assistant", "twin-review-cli", ASSISTANT_PROTOCOL, _OPERATIONS, False)


class ReworkReviewer(_ReviewerAdapter):
    descriptor = AdapterConformanceDescriptor("rework-review-v1", "assistant", "rework-review-cli", ASSISTANT_PROTOCOL, _OPERATIONS, False)
    decision = "REWORK"


class GarbledReviewer(_ReviewerAdapter):
    descriptor = AdapterConformanceDescriptor("garbled-review-v1", "assistant", "garbled-review-cli", ASSISTANT_PROTOCOL, _OPERATIONS, False)

    def review(self, request):
        return FakeAdapterObservation("COMPLETED", {"verdict": "looks fine"})


class DownReviewer(_ReviewerAdapter):
    descriptor = AdapterConformanceDescriptor("down-review-v1", "assistant", "down-review-cli", ASSISTANT_PROTOCOL, _OPERATIONS, False)

    def review(self, request):
        raise RuntimeError("reviewer backend is down")


PEER, TWIN, REWORK, GARBLED, DOWN = PeerReviewer(), TwinReviewer(), ReworkReviewer(), GarbledReviewer(), DownReviewer()
