"""Controller-owned, direct-argv check catalog for queued environment evidence."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Mapping

from .errors import ConfigurationError


CHECK_NAME = re.compile(r"[A-Za-z0-9._-]{1,64}")
CHECK_REPOSITORY = re.compile(r"[A-Za-z0-9._/-]{1,128}")
CHECK_ID_LIMIT = 200


def argv_valid(argv: Any) -> bool:
    return (isinstance(argv, list) and 0 < len(argv) <= 32 and
            all(isinstance(item, str) and item and len(item) <= 512 and "\x00" not in item and "\n" not in item for item in argv))


def argv_sha256(argv: list[str]) -> str:
    return hashlib.sha256(canonical(argv)).hexdigest()


def absent_words(check_id: str) -> str:
    return (f"check `{check_id}` is not in the check catalog; "
            f"add it with `forgecommand policy set check {check_id} -- PROGRAM [ARG ...]`")


def entry_shape_ok(check_id: Any, value: Any) -> bool:
    """A legacy {"argv"} entry or a bound {"argv","repository"} entry whose id is repository/name."""
    if not isinstance(check_id, str) or not isinstance(value, dict) or not argv_valid(value.get("argv")):
        return False
    if set(value) == {"argv"}:
        return True
    if set(value) != {"argv", "repository"}:
        return False
    repository = value["repository"]
    if not isinstance(repository, str) or not CHECK_REPOSITORY.fullmatch(repository) or len(check_id) > CHECK_ID_LIMIT:
        return False
    if not check_id.startswith(repository + "/"):
        return False
    return bool(CHECK_NAME.fullmatch(check_id[len(repository) + 1:]))


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def resolve(policy: Mapping[str, Any], check_ids: list[str]) -> tuple[str, list[dict[str, Any]]]:
    """Resolve symbolic IDs only; shell strings, aliases, and legacy checks fail."""
    catalog = policy.get("check_catalog")
    if not isinstance(catalog, dict) or set(catalog) != {"schema_version", "checks"} or catalog["schema_version"] != "1.0":
        raise ConfigurationError("controller check catalog is unavailable")
    checks = catalog["checks"]
    if not isinstance(checks, dict):
        raise ConfigurationError("controller check catalog is unavailable")
    for entry_id, entry in checks.items():
        if not entry_shape_ok(entry_id, entry):
            raise ConfigurationError("controller check catalog entry is malformed")
    digest = hashlib.sha256(canonical(catalog)).hexdigest()
    resolved: list[dict[str, Any]] = []
    for check_id in check_ids:
        if not isinstance(check_id, str):
            raise ConfigurationError("environment check is not catalog-bound")
        if check_id not in checks:
            raise ConfigurationError(absent_words(check_id))
        argv = checks[check_id]["argv"]
        resolved.append({"check_id": check_id, "argv": argv, "command_digest": argv_sha256(argv)})
    return digest, resolved


BINDS, NOT_THIS_REPOSITORY, BLOCKED = "binds", "other", "blocked"


def rename_words(check_id: str, repository_id: str) -> str:
    """The command-line way to give a check a full-repository-id name (P8-04 15.3); the words name only the command line."""
    check = check_id.rpartition("/")[2]
    new_id = f"{repository_id}/{check}"
    removal = "" if new_id == check_id else f", then `forgecommand policy set check {check_id} --remove`"
    page = f"On the Admin page: Policies > Checks, choose Add a check for {repository_id} named {check}" + (f", then Remove {check_id}." if new_id != check_id else ".")
    return f"Rename it with the command line: `forgecommand policy set check {new_id} -- PROGRAM [ARG ...]`{removal}. {page}"


def owner_rule(check_id: Any, entry: Any, repository_id: str) -> tuple[str, str]:
    """Whether the catalog check ``check_id`` is for ``repository_id`` (P8-04 contract 15.3), the one rule FULL verification and environment nodes share.

    Returns ``(BINDS, "")``, ``(NOT_THIS_REPOSITORY, "")`` or ``(BLOCKED, words)``.  A bound entry binds iff its ``repository`` is the repository.  An unbound
    entry's owner is the id up to its last ``/``: an owner containing ``/`` binds to exactly that owner; a single-segment owner equal to the repository id or its
    last segment blocks, because the controller cannot tell which repository it was meant for."""
    if not isinstance(check_id, str) or "/" not in check_id or not isinstance(entry, dict):
        return NOT_THIS_REPOSITORY, ""
    owner, _sep, check = check_id.rpartition("/")
    if not owner or not check:
        return NOT_THIS_REPOSITORY, ""
    bound = entry.get("repository")
    if bound is not None:
        return (BINDS, "") if bound == repository_id else (NOT_THIS_REPOSITORY, "")
    if "/" in owner:
        return (BINDS, "") if owner == repository_id else (NOT_THIS_REPOSITORY, "")
    if owner == repository_id or owner == repository_id.rsplit("/", 1)[-1]:
        return BLOCKED, (f"its short name {owner!r} matches the repository {repository_id}, so the controller cannot tell which repository it is for. "
                         + rename_words(check_id, repository_id))
    return NOT_THIS_REPOSITORY, ""


def node_check_id(spec_check_id: Any, member_id: str, repository_id: str) -> str:
    """The catalog id of a spec check ``<member_id>/<name>``: ``<repository_id>/<name>`` (R7-3).  The name has no further ``/``."""
    if not isinstance(spec_check_id, str):
        raise ConfigurationError("environment check is not catalog-bound")
    member, sep, name = spec_check_id.partition("/")
    if not sep or member != member_id or not name or "/" in name:
        raise ConfigurationError(f"environment check `{str(spec_check_id)[:100]}` is not named <member>/<check> for the member {member_id}; name it {member_id}/<check> in the environment's checks")
    return f"{repository_id}/{name}"


def catalog_digest(policy: Mapping[str, Any]) -> str:
    """The digest of the whole check catalog in ``policy``: what ``environment execute`` compares a confirmed environment's ``check_catalog_digest`` with,
    and what the Environments read compares it with to count the ones whose catalog changed.  A missing or malformed catalog raises ``ConfigurationError``."""
    return resolve(policy, [])[0]


def resolve_node_checks(policy: Mapping[str, Any], spec_checks: list[str], pairing: Mapping[str, str]) -> tuple[str, list[dict[str, Any]]]:
    """Resolve environment spec checks through the repository each one's member is paired with (P8-04 14.6 as amended by R7-3).

    ``pairing`` maps member id to repository id.  Each spec id resolves to the catalog entry ``<repository_id>/<name>``, which must bind to that repository by the
    15.3 owner rule; otherwise ``ConfigurationError`` states the fix.  The result keeps the spec id as ``check_id`` (the snapshot and its digests are unchanged),
    and returns the whole catalog's digest as ``resolve`` does."""
    digest = catalog_digest(policy)
    checks = policy["check_catalog"]["checks"]
    resolved: list[dict[str, Any]] = []
    for spec_check in spec_checks:
        member = spec_check.partition("/")[0] if isinstance(spec_check, str) else ""
        if member not in pairing:
            raise ConfigurationError(f"environment check `{str(spec_check)[:100]}` names a member the environment does not have")
        catalog_id = node_check_id(spec_check, member, pairing[member])
        entry = checks.get(catalog_id)
        if entry is None:
            raise ConfigurationError(absent_words(catalog_id) + f" (the environment check `{spec_check}` is the catalog check for repository {pairing[member]})")
        verdict, words = owner_rule(catalog_id, entry, pairing[member])
        if verdict == BLOCKED:
            raise ConfigurationError(f"check `{catalog_id}` cannot be used: {words}")
        if verdict != BINDS:
            raise ConfigurationError(f"check `{catalog_id}` is not for the repository {pairing[member]}; add one for it with "
                                     f"`forgecommand policy set check {pairing[member]}/{catalog_id.rpartition('/')[2]} -- PROGRAM [ARG ...]`")
        argv = entry["argv"]
        resolved.append({"check_id": spec_check, "argv": argv, "command_digest": argv_sha256(argv)})
    return digest, resolved
