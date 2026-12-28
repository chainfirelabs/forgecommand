"""Hierarchical capacity pools (capacity-policy-v1).

A policy is operator data: pools of ``{pool_id, selector, group_by, limit,
on_unknown[, unit]}`` over opaque dimension values taken from controller rows.
Usage is always derived from ACTIVE claims' stored dimension vectors, never a
counter, and an invalid policy refuses new claims instead of lifting limits.
Nothing here names a provider, model, or runtime.
"""
from __future__ import annotations

import copy
import hashlib
import json
import sqlite3
from dataclasses import dataclass, replace
from functools import lru_cache
from importlib.resources import files
from pathlib import Path
from typing import Any, Iterable, Mapping

from jsonschema import Draft202012Validator

from .environment_contracts import canonical_json_bytes
from .errors import ConductorError, ConfigurationError
from .filecache import StatKeyedCache

MAX_POLICY_BYTES = 65_536
POLICY_FILE = ("config", "capacity-policy.json")
UNITS = ("slots", "cpu", "memory", "gpu")


_POLICY_FILE_CACHE = StatKeyedCache()


@lru_cache(maxsize=None)
def _resource(name: str) -> Any:
    """A packaged schema resource, parsed once per process (the installed package does not change while running).  Treat as read-only."""
    return json.loads(files(__package__).joinpath("schemas", name).read_text(encoding="utf-8"))


def vocabulary() -> dict[str, Any]:
    return _resource("capacity-vocabulary-v1.json")


@lru_cache(maxsize=None)
def dimension_names() -> tuple[str, ...]:
    """The dimensions a claim's vector stores (a derived dimension, ``group``, is computed when a pool is judged and is never stored)."""
    return tuple(item["name"] for item in vocabulary()["dimensions"] if not item.get("derived"))


GROUP = "group"      # derived: a selector on it matches the claims whose repository is a current member of the named group (membership is read fresh)


@lru_cache(maxsize=None)
def _policy_validator() -> Draft202012Validator:
    return Draft202012Validator(_resource("capacity-policy-v1.schema.json"))


def default_policy() -> dict[str, Any]:
    """The built-in policy: no pools, so no extra limit beyond per-capability slots."""
    return {"schema_version": "1.0", "kind": "CapacityPolicy", "policy_id": "default", "pools": []}


def policy_digest(body: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json_bytes(dict(body))).hexdigest()


def validate_policy(raw: object) -> dict[str, Any]:
    """Exact-field validation; returns a normalized copy (``unit`` defaulted) or raises ConfigurationError."""
    if not isinstance(raw, dict):
        raise ConfigurationError("capacity policy must be a JSON object")
    validator = _policy_validator()
    errors = sorted(validator.iter_errors(raw), key=lambda item: list(item.absolute_path))
    if errors:
        first = errors[0]
        where = "/".join(str(part) for part in first.absolute_path) or "policy"
        raise ConfigurationError(f"capacity policy is invalid at {where}: {first.message[:200]}")
    pools = []
    seen: set[str] = set()
    for pool in raw["pools"]:
        if pool["pool_id"] in seen:
            raise ConfigurationError(f"capacity policy repeats pool_id {pool['pool_id']!r}")
        seen.add(pool["pool_id"])
        pools.append({**pool, "unit": pool.get("unit", "slots")})
    return {**raw, "pools": pools}


@dataclass(frozen=True)
class PolicyLoad:
    state: str  # VALID | INVALID
    digest: str
    body: dict[str, Any] | None
    reason: str
    source: str  # file | builtin-default


def load_policy_file(root: Path) -> PolicyLoad:
    """Read the policy file under ``root``; a missing file means the built-in default, anything unreadable is INVALID.

    The controller consults this for every claim; an unchanged regular file (stat-keyed, FR-39) is not re-read,
    re-hashed, or re-validated.  A missing file or a symlink is always evaluated afresh.
    """
    path = root.joinpath(*POLICY_FILE)
    if path.is_symlink() or not path.exists():
        return _load_policy_file(root)
    loaded = _POLICY_FILE_CACHE.get(path, lambda: _load_policy_file(root))
    return loaded if loaded.body is None else replace(loaded, body=copy.deepcopy(loaded.body))


def _load_policy_file(root: Path) -> PolicyLoad:
    path = root.joinpath(*POLICY_FILE)
    if not path.exists() and not path.is_symlink():
        body = default_policy()
        return PolicyLoad("VALID", policy_digest(body), body, "no capacity policy file; built-in default (no pools)", "builtin-default")
    try:
        if path.is_symlink() or not path.is_file():
            raise ConfigurationError("capacity policy path is not a regular file")
        with path.open("rb") as handle:
            data = handle.read(MAX_POLICY_BYTES + 1)
        if len(data) > MAX_POLICY_BYTES:
            raise ConfigurationError("capacity policy file is larger than 64 KiB")
        digest = hashlib.sha256(data).hexdigest()
        try:
            body = validate_policy(json.loads(data.decode("utf-8")))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ConfigurationError("capacity policy file is not valid UTF-8 JSON") from exc
        return PolicyLoad("VALID", policy_digest(body), body, "capacity policy file validated", "file")
    except ConfigurationError as exc:
        raw = b""
        try:
            raw = path.read_bytes()[: MAX_POLICY_BYTES + 1]
        except OSError:
            pass
        return PolicyLoad("INVALID", hashlib.sha256(raw).hexdigest(), None, str(exc)[:500], "file")
    except OSError as exc:
        return PolicyLoad("INVALID", hashlib.sha256(b"unreadable").hexdigest(), None, f"capacity policy file is unreadable: {exc.strerror}", "file")


class CapacityRefusal(ConductorError):
    """A new claim would exceed a pool, or the policy cannot be trusted."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


def active_policy(connection: sqlite3.Connection) -> tuple[dict[str, Any], str]:
    """The durably activated policy and its digest; INVALID or damaged state refuses (never unlimited)."""
    row = connection.execute(
        "SELECT state,policy_digest,payload_json,reason FROM capacity_policy_activations ORDER BY sequence_id DESC LIMIT 1"
    ).fetchone()
    if row is None:
        body = default_policy()
        return body, policy_digest(body)
    if row["state"] != "VALID":
        raise CapacityRefusal(
            "capacity_policy_invalid",
            f"capacity_policy_invalid: the capacity policy cannot be used ({row['reason']}), so no new work is claimed. "
            "Write the current pools to a file with `forgecommand policy export --document capacity capacity.json`, correct the pool the reason names, "
            "then run `forgecommand policy import capacity.json`; or, for a single pool, `forgecommand limits set-pool POOL_ID LIMIT` (or `forgecommand limits remove-pool POOL_ID`) "
            "once the policy is valid. Then retry; existing work is unaffected.",
        )
    try:
        body = validate_policy(json.loads(row["payload_json"]))
        if policy_digest(body) != row["policy_digest"]:
            raise ConfigurationError("recorded policy does not match its digest")
    except (ConfigurationError, TypeError, json.JSONDecodeError) as exc:
        raise CapacityRefusal(
            "capacity_policy_invalid",
            f"capacity_policy_invalid: the recorded capacity policy is damaged ({exc}), so no new work is claimed. Write the last good pools with `forgecommand policy export --document capacity capacity.json` "
            "(or start from `forgecommand limits show`), then run `forgecommand policy import capacity.json` to activate a valid policy, and retry.",
        ) from exc
    return body, str(row["policy_digest"])


def current_group_members(connection: sqlite3.Connection) -> dict[str, frozenset[str]]:
    """{group id: its current registered members}, read now from the group ledger (a pool on a group counts these, so a membership change takes effect at the next claim)."""
    from .groups import fold_events
    rows = connection.execute("SELECT event_id,group_id,event_type,repository_id,label,occurred_at,actor FROM repository_group_events ORDER BY event_id").fetchall()
    registered = {str(row[0]) for row in connection.execute("SELECT repository_id FROM repositories")}
    return {name: frozenset(item["members"] & registered) for name, item in fold_events(rows).items()}


# --- vectors ----------------------------------------------------------------

def make_vector(dimensions: Mapping[str, str | None], *, slots: int, demand: Mapping[str, int] | None = None) -> dict[str, Any]:
    names = dimension_names()
    extra = demand or {}

    def amount(name: str) -> int | None:
        # A key that is present but None means the demand is UNKNOWN (FR-24); an absent key is a declared zero.
        value = extra.get(name, 0)
        return None if value is None else int(value)

    return {
        "dimensions": {name: (None if dimensions.get(name) is None else str(dimensions[name])) for name in names},
        "demand": {"slots": int(slots), "cpu": amount("cpu"), "memory": amount("memory"), "gpu": amount("gpu")},
    }


def vector_from_claim(row: Any) -> dict[str, Any]:
    """A claim's stored vector; claims that predate schema 33 know only machine, global and slots."""
    raw = row["dimension_vector_json"]
    if raw:
        try:
            value = json.loads(raw)
            if isinstance(value, dict) and isinstance(value.get("dimensions"), dict) and isinstance(value.get("demand"), dict):
                return make_vector(value["dimensions"], slots=int(value["demand"].get("slots", row["slots"])), demand=value["demand"])
        except (TypeError, ValueError, json.JSONDecodeError):
            pass
    return make_vector({"global": "all", "machine": row["machine_id"]}, slots=int(row["slots"]))


def _in_group(allowed: Iterable[str], repository: str, groups: Mapping[str, frozenset[str]]) -> bool:
    return any(repository in groups.get(group, frozenset()) for group in allowed)


def _matches(pool: Mapping[str, Any], vector: Mapping[str, Any], *, candidate: bool, groups: Mapping[str, frozenset[str]] | None = None) -> str | None:
    """True/False match, or an unknown dimension name when the pool cannot be evaluated.

    For a candidate, an unknown dimension follows ``on_unknown``.  For an
    existing claim it counts as a match, so unknowns never hide usage.  A selector on
    ``group`` matches a claim whose repository is a current member of a named group;
    when the groups are not known the claim's membership is unknown.
    """
    for name, allowed in pool["selector"].items():
        if name == GROUP:
            repository = vector["dimensions"].get("repository")
            if repository is None or groups is None:
                if candidate and pool["on_unknown"] == "refuse":
                    return name
                continue
            if not _in_group(allowed, repository, groups):
                return ""
            continue
        value = vector["dimensions"].get(name)
        if value is None:
            if candidate and pool["on_unknown"] == "refuse":
                return name
            continue
        if value not in allowed:
            return ""
    return None


def _group_key(pool: Mapping[str, Any], vector: Mapping[str, Any]) -> tuple[str | None, ...]:
    return tuple(vector["dimensions"].get(name) for name in pool["group_by"])


def _same_group(candidate: tuple[str | None, ...], other: tuple[str | None, ...]) -> bool:
    return all(a is None or b is None or a == b for a, b in zip(candidate, other))


def _units(pool: Mapping[str, Any], vector: Mapping[str, Any]) -> int:
    """Units a vector uses in the pool's unit.  An existing claim with unknown demand counts as 0 (it was admitted under on_unknown)."""
    value = vector["demand"][pool["unit"]]
    return 0 if value is None else int(value)


def check_claim(policy: Mapping[str, Any], candidate: Mapping[str, Any], active: Iterable[Mapping[str, Any]], groups: Mapping[str, frozenset[str]] | None = None) -> None:
    """Refuse when any matching pool group would exceed its limit (usage derived from ``active`` vectors; ``groups`` are the groups' current members, read fresh by the caller)."""
    claims = list(active)
    for pool in policy["pools"]:
        verdict = _matches(pool, candidate, candidate=True, groups=groups)
        if verdict == "":
            continue
        if verdict:
            raise CapacityRefusal(
                f"capacity_pool_unknown:{pool['pool_id']}",
                f"capacity_pool_unknown:{pool['pool_id']}: pool {pool['pool_id']!r} cannot tell whether this claim belongs to it because "
                f"dimension {verdict!r} is unknown, and the pool refuses unknown values. Declare the value, or run: forgecommand limits set-pool {pool['pool_id']} {pool['limit']} --on-unknown match",
            )
        key = _group_key(pool, candidate)
        unknown_group = [name for name, value in zip(pool["group_by"], key) if value is None]
        if unknown_group and pool["on_unknown"] == "refuse":
            raise CapacityRefusal(
                f"capacity_pool_unknown:{pool['pool_id']}",
                f"capacity_pool_unknown:{pool['pool_id']}: pool {pool['pool_id']!r} groups by {unknown_group[0]!r}, which is unknown for this claim.",
            )
        used = sum(
            _units(pool, vector) if pool["unit"] != "slots" else int(vector["demand"]["slots"])
            for vector in claims
            if _matches(pool, vector, candidate=False, groups=groups) is None and _same_group(key, _group_key(pool, vector))
        )
        if candidate["demand"].get(pool["unit"]) is None and pool["on_unknown"] == "refuse":
            limited, demanded = ("worker slots", "slot") if pool["unit"] == "slots" else (pool["unit"], pool["unit"])
            raise CapacityRefusal(
                f"capacity_pool_unknown:{pool['pool_id']}",
                f"capacity_pool_unknown:{pool['pool_id']}: pool {pool['pool_id']!r} limits {limited}, and this task's {demanded} demand is unknown "
                f"(its capability requirement is missing or damaged). The pool refuses unknown demand; repair the plan, or run: forgecommand limits set-pool {pool['pool_id']} {pool['limit']} --on-unknown match",
            )
        need = _units(pool, candidate)
        if used + need > int(pool["limit"]):
            group = ", ".join(f"{name}={value}" for name, value in zip(pool["group_by"], key)) or "all matching claims"
            unit_word = "slot" if int(pool["limit"]) == 1 and pool["unit"] == "slots" else pool["unit"]
            raise CapacityRefusal(
                f"capacity_pool_exhausted:{pool['pool_id']}",
                f"capacity_pool_exhausted:{pool['pool_id']}: pool {pool['pool_id']!r} ({group}) has {used} of {pool['limit']} {unit_word} in use "
                f"and this claim needs {need}. Wait for running work to finish, or raise the limit (Admin page, Limits; at the workstation: forgecommand limits set-pool).",
            )


def usage_report(connection: sqlite3.Connection) -> dict[str, Any]:
    """Read-only pool usage derived from ACTIVE claims."""
    connection.row_factory = sqlite3.Row
    activation = connection.execute(
        "SELECT sequence_id,state,policy_digest,payload_json,reason,activated_at FROM capacity_policy_activations ORDER BY sequence_id DESC LIMIT 1"
    ).fetchone()
    report: dict[str, Any] = {"schema_version": "1.0", "policy": None, "state": "VALID", "pools": []}
    try:
        policy, digest = active_policy(connection)
    except CapacityRefusal as exc:
        report.update({"state": "INVALID", "reason": str(exc), "policy": {"digest": activation["policy_digest"] if activation else None}})
        return report
    report["policy"] = {
        "policy_id": policy["policy_id"], "digest": digest, "source": "activation" if activation else "builtin-default",
        "activated_at": activation["activated_at"] if activation else None,
    }
    claims = connection.execute(
        "SELECT slots,machine_id,dimension_vector_json FROM capability_claims WHERE state='ACTIVE'"
    ).fetchall()
    vectors = [vector_from_claim(row) for row in claims]
    members = current_group_members(connection) if any(GROUP in pool["selector"] for pool in policy["pools"]) else None
    for pool in policy["pools"]:
        groups: dict[tuple[str | None, ...], int] = {}
        for vector in vectors:
            if _matches(pool, vector, candidate=False, groups=members) is None:
                key = _group_key(pool, vector)
                groups[key] = groups.get(key, 0) + (_units(pool, vector) if pool["unit"] != "slots" else int(vector["demand"]["slots"]))
        if not pool["group_by"] and not groups:
            groups[()] = 0
        report["pools"].append({
            "pool_id": pool["pool_id"], "unit": pool["unit"], "limit": pool["limit"], "on_unknown": pool["on_unknown"],
            "group_by": list(pool["group_by"]), "selector": pool["selector"],
            "groups": [
                {"key": dict(zip(pool["group_by"], key)), "used": used, "limit": pool["limit"], "available": max(0, pool["limit"] - used)}
                for key, used in sorted(groups.items(), key=lambda item: tuple("" if v is None else v for v in item[0]))
            ],
        })
    return report
