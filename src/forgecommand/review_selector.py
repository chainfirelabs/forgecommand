"""ReviewerSelector: choose a reviewer from enablement, Fleet, and qualification data.

When at least one assistant adapter is ENABLED for the reviewer role, the
selector offers it (re-proven against the active Fleet epoch, role
qualification, conformance, and pinned module bytes by
``AdapterLifecycle.select``).  When nothing is enabled it offers nothing and
the controller walks the reviewer job list (Stage 17b.1); ``route_candidate``
describes one entry of that list for the independence proof and the operating
profile's allowlists.  The selector never calls a reviewer and never writes.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from .adapter_allowlist import load_from_root
from .adapter_lifecycle import AdapterLifecycle, AdapterSelection
from .capabilities import is_known_tier, normalize_tier, tier_rank
from .errors import ConfigurationError
from .adapter_builtins import HOSTED_KIND, TOOL_KINDS
from .connections import LOCAL_MODEL
from .machines import LOCAL_MACHINE_ID
from .review_policy import ModelFacts, same_model_identity_text

SOURCE_ADAPTER = "ADAPTER"
SOURCE_LIST = "JOB_LIST"


@dataclass(frozen=True)
class ReviewerCandidate:
    source: str
    capability_id: str | None
    endpoint_id: str | None
    url_digest: str | None
    adapter_id: str | None
    adapter_digest: str | None
    provider: str | None
    served_model_id: str | None
    machine_id: str
    tier: str | None
    catalog_digest: str | None
    selection: AdapterSelection | None = None
    # The model name an operating-profile allowlist matches (the same spelling worker claims use), else the served model id.
    model_identity: str | None = None

    @property
    def allowlist_dimensions(self) -> dict[str, str | None]:
        """The provider/model/runtime/machine facts an operating-profile allowlist is checked against before any reviewer is called."""
        return {"provider": self.provider, "model": self.model_identity or self.served_model_id,
                "runtime": self.adapter_id, "machine": self.machine_id}

    @property
    def facts(self) -> ModelFacts:
        return ModelFacts(self.provider, self.served_model_id, self.catalog_digest)


def _digest(text: str | None) -> str | None:
    return None if text is None else hashlib.sha256(text.encode("utf-8")).hexdigest()


class ReviewerSelector:
    def __init__(self, database: Any, settings: Any):
        self.db = database
        self.settings = settings
        self.last_registry: Any = None

    # ------------------------------------------------------------- enabled adapters
    def enabled_adapter(self, *, min_tier: str | None = None) -> ReviewerCandidate | None:
        """The enabled reviewer adapter, or None when nothing is enabled (the legacy routing then applies)."""
        if not self.db.query("SELECT 1 FROM adapter_enablement_events WHERE event_type='ENABLED' LIMIT 1"):
            return None
        lifecycle = AdapterLifecycle(self.db, load_from_root(self.settings.root))
        self.last_registry = lifecycle.registry
        selection = lifecycle.select("reviewer")
        if selection is None:
            return None
        payload = selection.profile.envelope.payload
        binding = payload["qualification_binding"]
        endpoint = self._fleet_endpoint(binding["fleet_id"], binding["manifest_digest"], binding["capability_id"])
        tier = endpoint.get("tier")
        if is_known_tier(tier):
            tier = normalize_tier(tier)  # a Fleet manifest written under an old name is shown and compared by the current name
        if min_tier is not None and (not is_known_tier(tier) or tier_rank(tier) < tier_rank(min_tier)):
            raise ConfigurationError(f"the enabled reviewer is below the required tier {min_tier!r}")
        return ReviewerCandidate(SOURCE_ADAPTER, binding["capability_id"], endpoint.get("endpoint_id"), _digest(endpoint.get("url")),
                                 selection.adapter_id, selection.adapter_digest, payload["provider"], payload["model"], LOCAL_MACHINE_ID,
                                 tier, endpoint.get("catalog_digest"), selection, payload["model"])

    def _fleet_endpoint(self, fleet_id: str, manifest_digest: str, capability_id: str) -> dict[str, Any]:
        rows = self.db.query("SELECT payload_json FROM fleet_manifests WHERE fleet_id=? AND payload_sha256=?", (fleet_id, manifest_digest))
        if not rows:
            raise ConfigurationError("the enabled reviewer's Fleet manifest is unavailable")
        for item in json.loads(rows[0]["payload_json"]).get("endpoints", []):
            if item.get("capability_id") == capability_id:
                return dict(item)
        raise ConfigurationError("the enabled reviewer's Fleet endpoint is unavailable")

    # ------------------------------------------------------------------ the reviewer job list
    def route_candidate(self, entry: Any) -> ReviewerCandidate:
        """What is known about one entry of the reviewer list, for the operating profile's allowlists and the independence proof (unknown fields stay None and fail closed)."""
        dimensions = dict(getattr(entry, "dimensions", {}) or {})
        connection = dict(getattr(entry, "connection", {}) or {})
        if connection.get("kind") == LOCAL_MODEL:
            try:
                endpoint = self.settings.endpoint(str(connection.get("endpoint_id")))
            except Exception:  # noqa: BLE001 - an endpoint that is not configured is a candidate that knows nothing
                return ReviewerCandidate(SOURCE_LIST, None, None, None, None, None, None, None, LOCAL_MACHINE_ID, None, None, None, None)
            return ReviewerCandidate(SOURCE_LIST, None, endpoint.endpoint_id, _digest(endpoint.url), None, None, endpoint.provider, endpoint.served_model_id, LOCAL_MACHINE_ID,
                                     endpoint.capability_tier, endpoint.catalog_digest, None, endpoint.model_identity)
        if connection.get("kind") in TOOL_KINDS:
            return ReviewerCandidate(SOURCE_LIST, None, None, None, dimensions.get("runtime"), None, dimensions.get("provider"), connection.get("model"), LOCAL_MACHINE_ID, None, None, None,
                                     connection.get("model"))
        machine = dimensions.get("machine") if connection.get("kind") == HOSTED_KIND else LOCAL_MACHINE_ID      # a hosted API is at its own host, never on this machine
        return ReviewerCandidate(SOURCE_LIST, None, None, None, dimensions.get("runtime"), None, dimensions.get("provider"), dimensions.get("model"), machine, None, None, None,
                                 getattr(entry, "identity", None) or dimensions.get("model"))

    # -------------------------------------------------------------------- executor
    def executor_facts(self, executor_identity: str) -> ModelFacts:
        """What is known about the executor's model; unknown fields stay None and fail closed."""
        for endpoint in self.settings.inference_endpoints:
            if endpoint.model_identity == executor_identity:
                return ModelFacts(endpoint.provider, endpoint.served_model_id, endpoint.catalog_digest)
        try:
            from .settings_store import SettingsStore
            for connection in SettingsStore(self.db).current().connections:
                if connection.get("kind") in TOOL_KINDS and same_model_identity_text(connection.get("model"), executor_identity):
                    return ModelFacts(TOOL_KINDS[connection["kind"]].provider, connection["model"], None)
        except Exception:  # noqa: BLE001 - unknown stays unknown
            pass
        return ModelFacts(None, None, None)

    def executor_sessions(self, attempt_id: str) -> tuple[str, ...]:
        rows = self.db.query("SELECT runner_id,session_id FROM runtime_runs WHERE attempt_id=?", (attempt_id,))
        values: list[str] = []
        for row in rows:
            values.extend(str(item) for item in (row["runner_id"], row["session_id"]) if item)
        return tuple(values)
