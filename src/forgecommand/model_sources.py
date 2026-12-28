"""``model change --replace-sources`` when the observed identity is UNCHANGED (FC-IDSRC): record new declared identity sources without a Fleet change.

The new sources must be read successfully and show exactly the identity already recorded, which is the proof that they point at the same server
(a renamed container, a moved file).  Only ``identity_sources`` of that one endpoint entry (and ``config_files``, the per-file list behind its unchanged
``config_digest``) is written, through ``setup_endpoint.apply`` (backup,
record, atomic replace, load check, then a check that the loaded entry has exactly the new sources).  Identity sources are not part of the Fleet
manifest (it carries provider, model, build and the three digests), so no Fleet version, deployment profile or requalification is involved.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import model_change as mc
from . import setup_endpoint as se
from .config import Settings
from .errors import ConfigurationError

RECORD_SOURCES = "endpoint-sources"


def build(settings: Settings, endpoint_id: str, *, flagged: dict[str, Any], model: str | None, build: str | None, reason: str | None, seams: mc.Seams) -> dict[str, Any] | None:
    """The plan (pure reads), or ``None`` when the observed identity differs from the recorded one (the ordinary model change plan applies then)."""
    endpoint = mc._endpoint(settings, endpoint_id)  # noqa: SLF001 - model_change and setup_endpoint helpers shared within the package
    sources = mc.checked_sources(endpoint, flagged, build, True)
    changes = mc.source_changes(endpoint, flagged)
    observation = mc.observe(endpoint, sources, seams, model=model, build=build, policy=settings.inference_network_policy)
    if observation.identity is None:
        reasons = "; ".join(f"{item['source']}: {item['reason']}" for item in observation.problems)
        raise mc.refuse("SOURCE_UNREADABLE", "The running server's identity could not be observed through the new sources.", f"{reasons}. Unknown identity is never recorded.", "fix each source named above, then run this again.")
    state, _differences = mc._state(endpoint, observation)  # noqa: SLF001 - model_change and setup_endpoint helpers shared within the package
    if state != "UNCHANGED":
        return None
    before, body, _status = mc.read_config(mc.controller_config_path(settings))
    pool = body.get("inference_endpoints")
    entry = next((item for item in (pool or {}).get("endpoints", []) if isinstance(item, dict) and item.get("endpoint_id") == endpoint_id), None) if isinstance(pool, dict) else None
    if entry is None or not isinstance(pool, dict):
        raise mc.refuse("CONFIG_ENTRY_MISSING", f"config/controller.json has no inference_endpoints entry for {endpoint_id!r}.", "The file changed while this ran, so there is nothing to update.", "run the command again.")
    pool["schema_version"] = "1.3"
    entry["identity_sources"] = json.loads(json.dumps(sources))
    mc.store_file_list(entry, observation.config_files, observation.identity["config_digest"])     # unchanged digest, so the list is the one behind the recorded digest
    after = mc.render_config(body)
    try:
        Settings.from_body(Path(settings.root), json.loads(after.decode("utf-8")))
    except ConfigurationError as exc:
        raise mc.refuse("NEW_CONFIG_INVALID", "The updated endpoint configuration would not load.", f"{exc}.", "check the source flags.") from exc
    inputs = {"endpoint_id": endpoint_id, "source_changes": changes, "reason": reason, "observed_identity": observation.identity}
    digest = se._sha(se._canonical({"action": "sources", "before_sha256": se._sha(before), "after_sha256": se._sha(after), "inputs": inputs}))  # noqa: SLF001 - model_change and setup_endpoint helpers shared within the package
    return {"endpoint_id": endpoint_id, "source_changes": changes, "sources_after": sources, "before_sha256": se._sha(before), "after_sha256": se._sha(after),  # noqa: SLF001 - model_change and setup_endpoint helpers shared within the package
            "inputs": inputs, "digest": digest, "_after": after, "_before": before}


def lines(plan: dict[str, Any]) -> list[str]:
    return [f"Identity sources for endpoint {plan['endpoint_id']}:", *(f"  - {line}" for line in mc.source_change_lines(plan["source_changes"])),
            "The new sources show exactly the identity already recorded, so this is the same server.",
            "Only identity_sources of this endpoint, and the path and digest of each of its configuration files, are rewritten in config/controller.json (backed up first); "
            "no Fleet version, profile or requalification is involved."]


def apply(settings: Settings, plan: dict[str, Any], *, actor: str) -> dict[str, Any]:
    def check(loaded: Settings) -> None:
        found = [item for item in loaded.inference_endpoints if item.endpoint_id == plan["endpoint_id"]]
        if len(found) != 1 or found[0].identity_sources != plan["sources_after"]:
            raise ConfigurationError(f"the endpoint {plan['endpoint_id']} does not have exactly the new identity sources in the configuration")
    return se.apply(settings, plan, actor=actor, action="model change identity sources", record_directory=RECORD_SOURCES, check=check)
