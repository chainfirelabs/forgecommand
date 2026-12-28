"""PX-R9: the additive worker report fields (contract results/px11-r9-contract.md S1.3, S5, S7 and the retained_contract number).  The worker's own schema copy is now
byte-identical to controller tip 1f9e0d78 and has them all; the tests that still validate against an OLDER pinned controller schema (fixtures 2a4f3eed, cb7d8f96) get the
same members added here, only where the schema lacks them (so against the current schema this changes nothing).  It also requires ``retained[].retention_id``, which the
schema keeps optional (an older worker omits it) and this worker always sends."""
from __future__ import annotations

from typing import Any

REMEDIATION_PROPERTY = {"anyOf": [{"type": "string", "maxLength": 300}, {"type": "null"}]}
RETENTION_ID_PROPERTY = {"type": "string", "pattern": "^[0-9a-f]{32}$"}
OPTIN_PROPERTY = {"type": "object", "additionalProperties": False, "required": ["state", "revision", "qualified"],
                  "properties": {"state": {"enum": ["none", "active", "expired", "ambiguous", "mismatch"]},
                                 "revision": {"anyOf": [{"type": "integer", "minimum": 1}, {"type": "null"}]}, "qualified": {"const": False}}}
CONTRACT_PROPERTY = {"type": "integer", "minimum": 1, "maximum": 1000}


def with_r9_fields(defs: dict[str, Any]) -> dict[str, Any]:
    """The ``$defs`` with the PX-R9 additive members (changed in place and returned)."""
    defs["commandResult"]["properties"].setdefault("command", {"type": "string", "maxLength": 60})
    defs["signalBound"]["properties"].setdefault("remediation", REMEDIATION_PROPERTY)
    guard = defs["spaceGuardReport"]["properties"]
    guard.setdefault("process_group_optin", OPTIN_PROPERTY)
    guard.setdefault("retained_contract", CONTRACT_PROPERTY)
    retained = guard.get("retained", {}).get("items")
    if retained is not None:
        retained["properties"].setdefault("retention_id", RETENTION_ID_PROPERTY)
        if "retention_id" not in retained.get("required", []):
            retained["required"] = [*retained.get("required", []), "retention_id"]
    return defs
