"""A digest-pinned mock assistant adapter whose provider rejects its credentials (final validation only).

Loaded by ``forgecommand.adapter_allowlist`` from an allowlist file, never
imported by the controller.  It behaves like any conformant adapter for the
registry fixtures; a request that names the ``auth-denied`` fixture raises the
error a provider client raises on an invalid or expired key, carrying a
canary secret in its message so tests can prove the controller never persists
provider error text.
"""
from __future__ import annotations

from forgecommand.adapter_contracts import ASSISTANT_PROTOCOL, AdapterConformanceDescriptor, FakeAdapterObservation
from forgecommand.failures import FailureClass

AUTH_CANARY = "sk-canary-0123456789abcdef-must-never-be-stored"


class ProviderAuthenticationError(Exception):
    """What a provider client raises on HTTP 401; the controller maps ``failure_class`` and discards the text."""

    failure_class = FailureClass.AUTHENTICATION_UNAVAILABLE


class AuthDeniedAdapter:
    descriptor = AdapterConformanceDescriptor("denied-auth-v1", "assistant", "denied-auth-cli", ASSISTANT_PROTOCOL, ("complete", "cancel", "telemetry"), False)

    def complete(self, request):
        fixture = request["fixture"]
        if fixture == "auth-denied":
            raise ProviderAuthenticationError(f"401 Unauthorized: invalid API key {AUTH_CANARY}")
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


DENIED = AuthDeniedAdapter()
