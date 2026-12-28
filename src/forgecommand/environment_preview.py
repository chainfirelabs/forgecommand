"""Pure, fail-closed EnvironmentSpec inspection and preview contracts.

This module is deliberately below the controller boundary.  It reads only
operator-selected files and local Git metadata; it never opens a database,
contacts a service, or writes a cache.  Confirmation is implemented by the
ledger layer, which calls :func:`reinspect` immediately before its transaction.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from .environment_contracts import (
    CONTRACT_VERSION, EnvironmentSpec, _digest, _id, _sha, _text,
    canonical_json_bytes, payload_sha256, read_json_file, safe_git_ref,
)
from .errors import ConfigurationError
from .workstation_setup import checkout_git_state as _retained_git

_KINDS = {"environment-inspection": "environment-inspection-v1.schema.json",
          "environment-preview": "environment-preview-v1.schema.json",
          "environment-edit": "environment-edit-v1.schema.json"}
_EDITABLE = {"scopes", "checks", "risk", "acceptance_criteria", "nodes", "edges",
             "artifacts", "service_nodes", "resource_nodes", "qualification_requirements"}
_PLANNER_ID = "deterministic-environment-planner-v1"
NOT_MADE_WORDS = ("This preview was not made by the controller (its plan does not match what the controller would build from the repositories and policy it holds), so it was not used. "
                  "Nothing was changed. Draft the environment again.")
CHANGED_WORDS = ("The repositories or the policy changed since this preview was made, so it was not used. Nothing was changed. Draft the environment again.")


class EnvironmentRepositoryRefused(ConfigurationError):
    """One registered repository cannot be used for an environment now (N3, R2-M1).

    The answer carries the repository id, a fixed cause and ``detail_code``; it never carries the inner reader's message, which can hold the checkout path."""

    _CAUSES = {
        "off_branch": "its checkout is not on its registered branch",
        "checkout_changed": "its checkout has uncommitted changes, or its commit is not the one the controller registered",
        "checkout_unreadable": "its checkout could not be read",
        "no_head": "its checkout has no readable commit",
        "status_unreadable": "the state of its checkout could not be read",
        "not_registered": "it is not a registered repository",
    }

    def __init__(self, repository_id: str, detail_code: str, *, default_branch: str | None = None, observed_ref: str | None = None) -> None:
        if detail_code not in self._CAUSES:
            detail_code = "checkout_unreadable"
        self.repository_id, self.detail_code = repository_id, detail_code
        if detail_code == "off_branch" and default_branch:
            seen = observed_ref[len("refs/heads/"):] if isinstance(observed_ref, str) and observed_ref.startswith("refs/heads/") else None
            seen = seen if seen is not None and re.fullmatch(r"[A-Za-z0-9._/@+-]{1,120}", seen) else None
            on = f"branch {seen}" if seen else "a detached commit"
            message = (f"Repository {repository_id} is not on its registered branch {default_branch} (its checkout is on {on}). Every registered repository must be on its registered branch "
                       "before an environment can be drafted or confirmed. Switch that checkout back, or remove the repository from the registry, then draft again.")
        elif detail_code == "not_registered":
            message = (f"Repository {repository_id} is not registered with the controller, so it cannot be part of an environment. Nothing was changed. "
                       "Choose repositories from the list of registered repositories.")
        else:
            message = (f"Repository {repository_id} cannot be used for an environment now: {self._CAUSES[detail_code]}. Nothing was changed. "
                       "Fix that checkout (it must be on its registered branch with no uncommitted changes), then draft again.")
        super().__init__(message)

    @classmethod
    def from_reader(cls, repository_id: str, error: BaseException) -> "EnvironmentRepositoryRefused":
        """Classify a checkout reader's failure by its fixed shape and drop its text (which holds the path)."""
        text = str(error)
        if "no exact HEAD" in text:
            return cls(repository_id, "no_head")
        if "cannot read repository status" in text:
            return cls(repository_id, "status_unreadable")
        if "ref does not match" in text:
            return cls(repository_id, "off_branch")
        if "cleanliness does not match" in text:
            return cls(repository_id, "checkout_changed")
        return cls(repository_id, "checkout_unreadable")


def _editable(value: Any, *, members: set[str] | None = None) -> dict[str, Any]:
    """Validate the complete, deliberately small editable preview surface.

    The JSON schema catches wire-shape errors before this code is reached.  We
    repeat the semantic bounds here because previews may be supplied directly
    to the durable confirmation path.  Nothing outside these ten fields can
    be edited, and a nested object is never treated as an open-ended bag.
    """
    if not isinstance(value, dict) or set(value) - _EDITABLE:
        raise ConfigurationError("preview editable fields are invalid")
    member_ids = members or set()
    def named_map(field: str, validator: Any) -> None:
        raw = value.get(field)
        if raw is None:
            return
        if not isinstance(raw, dict) or len(raw) > 64:
            raise ConfigurationError(f"preview {field} are invalid")
        for member, entries in raw.items():
            _id(member, f"preview {field} member")
            if member_ids and member not in member_ids:
                raise ConfigurationError(f"preview {field} member is unknown")
            if not isinstance(entries, list) or not entries or len(entries) > 64:
                raise ConfigurationError(f"preview {field} entries are invalid")
            seen: set[str] = set()
            for entry in entries:
                # Standalone EnvironmentEdit envelopes have no inspection
                # member list.  They can still prove the namespace agrees
                # with their own map key; the rebased preview later proves
                # that key against the inspected authority.
                validator(entry, member_ids or {member}, f"preview {field}")
                if entry in seen:
                    raise ConfigurationError(f"preview {field} entries duplicate")
                seen.add(entry)
    from .environment_contracts import _check, _scope, _list
    named_map("scopes", _scope)
    named_map("checks", _check)
    if "risk" in value and value["risk"] not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        raise ConfigurationError("preview risk is invalid")
    for field in ("acceptance_criteria", "qualification_requirements"):
        if field in value:
            entries = _list(value[field], f"preview {field}")
            normalized = [_text(entry, f"preview {field}", limit=512) for entry in entries]
            if len(set(normalized)) != len(normalized):
                raise ConfigurationError(f"preview {field} duplicate")
    if "artifacts" in value:
        entries = _list(value["artifacts"], "preview artifacts", empty=True)
        ids = [_id(entry, "preview artifact") for entry in entries]
        if len(set(ids)) != len(ids):
            raise ConfigurationError("preview artifacts duplicate")
    for field in ("service_nodes", "resource_nodes"):
        if field in value:
            entries = _list(value[field], f"preview {field}", empty=True)
            ids = [_id(entry, f"preview {field} node") for entry in entries]
            if len(set(ids)) != len(ids):
                raise ConfigurationError(f"preview {field} duplicate")
    if "service_nodes" in value and "resource_nodes" in value:
        if set(value["service_nodes"]) & set(value["resource_nodes"]):
            raise ConfigurationError("preview service/resource nodes overlap")
    if "edges" in value:
        edges = value["edges"]
        if not isinstance(edges, dict) or len(edges) > 64:
            raise ConfigurationError("preview edges are invalid")
        for node, dependencies in edges.items():
            _id(node, "preview edge node")
            ids = [_id(item, "preview edge dependency") for item in _list(dependencies, "preview edge dependencies", empty=True)]
            if len(set(ids)) != len(ids) or node in ids:
                raise ConfigurationError("preview edge dependencies are invalid")
    if "nodes" in value:
        nodes = _list(value["nodes"], "preview nodes")
        seen: set[str] = set(); orders: set[int] = set()
        required = {"node_id", "kind", "member_id", "depends_on", "inputs", "outputs", "scopes", "checks", "order"}
        for node in nodes:
            if not isinstance(node, dict) or set(node) != required:
                raise ConfigurationError("preview node fields are invalid")
            node_id = _id(node["node_id"], "preview node")
            if node_id in seen or node["kind"] not in {"repository", "service", "resource"}:
                raise ConfigurationError("preview node identity or kind is invalid")
            seen.add(node_id)
            if node["kind"] == "repository":
                member = _id(node["member_id"], "preview repository node member")
                if member_ids and member not in member_ids:
                    raise ConfigurationError("preview repository node member is unknown")
            elif node["member_id"] is not None:
                raise ConfigurationError("preview service/resource node member must be null")
            if (not isinstance(node["order"], int) or isinstance(node["order"], bool)
                    or node["order"] < 0 or node["order"] in orders):
                raise ConfigurationError("preview node order is invalid")
            orders.add(node["order"])
            for field in ("depends_on", "inputs", "outputs"):
                entries = [_id(item, f"preview node {field}") for item in _list(node[field], f"preview node {field}", empty=True)]
                if len(set(entries)) != len(entries):
                    raise ConfigurationError(f"preview node {field} duplicate")
            for field, validator in (("scopes", _scope), ("checks", _check)):
                entries = _list(node[field], f"preview node {field}", empty=True)
                namespaces = member_ids or {str(item).split("/", 1)[0] for item in entries if isinstance(item, str) and "/" in item}
                normalized = [validator(item, namespaces, f"preview node {field}") for item in entries]
                if len(set(normalized)) != len(normalized):
                    raise ConfigurationError(f"preview node {field} duplicate")
    return value


MAX_DESCRIPTION = 2_000


def description_text_is_valid(text: Any) -> bool:
    """The one shape rule for an environment description as typed: text of at most MAX_DESCRIPTION characters with no control character but a line break or tab."""
    return isinstance(text, str) and len(text) <= MAX_DESCRIPTION and not any(ord(ch) < 32 and ch not in "\n\t" for ch in text)


class DescriptionRefused(ConfigurationError):
    """R23-ENV-POLISH item 1 (ECO-D-302 D3): a description refused in words a person can act on.  The words never repeat the text."""


_DO_THIS = "Shorten it and put the detail under Acceptance criteria."


def description_refusal(text: Any) -> str:
    """The plain words that refuse ``text`` as typed, or '' when the shape rule (description_text_is_valid) accepts it."""
    if not isinstance(text, str):
        return f"The description must be text of at most {MAX_DESCRIPTION} characters."
    if len(text) > MAX_DESCRIPTION:
        return f"The description is too long: it has {len(text)} characters, and the limit is {MAX_DESCRIPTION} characters. {_DO_THIS}"
    if not description_text_is_valid(text):
        return ("The description has a control character, and the only ones allowed are line breaks and tabs. "
                "Delete that character and try again. Pasted text often carries one.")
    return ""


def bounded_description(text: Any) -> str:
    """R23-ENV-DESCRIPTION (ECO-D-241): the description as the plan keeps it and every part receives it.

    Bounded like the request text a task's objective comes from (trimmed, refused when too long) and passed through the same redaction (security.redact_text), so a secret
    pasted into the box is never kept or sent.  An empty result means the plan has no description, and the preview then has exactly its old shape."""
    from .security import redact_text
    refusal = description_refusal(text)
    if refusal:
        raise DescriptionRefused(refusal)
    kept = redact_text(text.strip())
    if len(kept) > MAX_DESCRIPTION:
        raise DescriptionRefused(f"The description is too long after secrets are replaced. Replacing what looks like a password, key or token made it longer, "
                                 f"{len(kept)} characters, and the limit is {MAX_DESCRIPTION} characters. {_DO_THIS}")
    refusal = description_refusal(kept)
    if refusal:
        raise DescriptionRefused(refusal)
    return kept


def normalized_prompt_digest(prompt: str) -> str:
    """Return the bounded, whitespace-normalized planner input identity."""
    if not isinstance(prompt, str):
        raise ConfigurationError("environment planner prompt is invalid")
    normalized = " ".join(prompt.split())
    if len(normalized) > 4096:
        raise ConfigurationError("environment planner prompt exceeds bound")
    return payload_sha256({"prompt": normalized})


def planner_request(inspection: "EnvironmentInspection", *, prompt: str = "",
                    planner_identity: str = _PLANNER_ID) -> dict[str, Any]:
    """Construct a deterministic, no-network planner request.

    A caller may hand this compact object to an external planner, but normal
    tests and normal preview construction use no live planner at all.
    """
    _text(planner_identity, "environment planner identity", limit=256)
    body = {"schema_version": "1.0", "planner_identity": planner_identity,
            "inspection_digest": inspection.digest,
            "prompt_digest": normalized_prompt_digest(prompt),
            "editable_fields": sorted(_EDITABLE)}
    return {**body, "request_digest": payload_sha256(body)}


def bounded_planner_result(inspection: "EnvironmentInspection", *, prompt: str = "",
                           planner_identity: str = _PLANNER_ID,
                           proposal: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Validate a deterministic fake planner response without executing one."""
    request = planner_request(inspection, prompt=prompt, planner_identity=planner_identity)
    if proposal is None:
        return {"status": "NEEDS_CLARIFICATION", "questions": ["Provide a bounded deterministic environment proposal before previewing."],
                "planner": {**request, "output_digest": payload_sha256({"status": "NEEDS_CLARIFICATION"})}}
    output = dict(proposal)
    try:
        _editable(output, members={item["member_id"] for item in inspection.envelope["payload"]["members"]})
    except ConfigurationError:
        return {"status": "NEEDS_CLARIFICATION", "questions": ["Proposal contains fields outside the editable environment contract."],
                "planner": {**request, "output_digest": payload_sha256(output)}}
    return {"status": "PROPOSAL", "proposal": output,
            "planner": {**request, "output_digest": payload_sha256(output)}}


def _schema(kind: str) -> None:
    from importlib.resources import files
    try:
        body = json.loads(files("forgecommand").joinpath("schemas", _KINDS[kind]).read_text())
    except (KeyError, OSError, json.JSONDecodeError) as exc:
        raise ConfigurationError("environment contract schema is unavailable") from exc
    return body


def _validate(kind: str, body: Any) -> None:
    try:
        Draft202012Validator(_schema(kind)).validate(body)
    except ValidationError as exc:
        raise ConfigurationError(f"{kind} schema rejected") from exc


def _envelope(kind: str, body: Any) -> tuple[str, dict[str, Any], str]:
    _validate(kind, body)
    if not isinstance(body, dict) or set(body) != {"schema_version", "object_id", "payload", "payload_sha256"}:
        raise ConfigurationError("environment contract envelope is invalid")
    if body["schema_version"] != CONTRACT_VERSION or not isinstance(body["payload"], dict):
        raise ConfigurationError("environment contract version or payload is invalid")
    object_id = _id(body["object_id"], "environment contract object_id")
    digest = _digest(body["payload_sha256"], "environment contract payload_sha256")
    if digest != payload_sha256(body["payload"]):
        raise ConfigurationError("environment contract payload digest does not match")
    return object_id, body["payload"], digest


def _wrap(object_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    return {"schema_version": CONTRACT_VERSION, "object_id": object_id,
            "payload": payload, "payload_sha256": payload_sha256(payload)}


def _stable(prefix: str, value: Any) -> str:
    return prefix + "-" + hashlib.sha256(canonical_json_bytes(value)).hexdigest()[:48]


def _checkout_git(directory: Path) -> dict[str, Any]:
    """Use the Slice-3 retained-FD Git reader for every inspection call.

    The reader pins the selected directory descriptor, disables fsmonitor,
    hooks, credentials, filters and prompts, passes the descriptor to Git, and
    applies a timeout to every call.  Keeping this wrapper deliberately tiny
    prevents a future environment feature from quietly reintroducing a raw
    pathname subprocess read.
    """
    try:
        return _retained_git(directory)
    except (ConfigurationError, OSError) as exc:
        raise ConfigurationError("environment inspection cannot read Git metadata") from exc


def _registry_entries(registry: Mapping[str, Any]) -> list[dict[str, Any]]:
    # Read-only registry export: the controller's full configuration has other
    # fields, but this bounded projection is intentionally the only authority
    # accepted at this boundary.
    entries = registry.get("repositories") if isinstance(registry, dict) else None
    if not isinstance(entries, list) or not entries or len(entries) > 64:
        raise ConfigurationError("environment registry must contain bounded repositories")
    result: list[dict[str, Any]] = []
    seen: set[str] = set()
    members: set[str] = set()
    checkouts: set[str] = set()
    for item in entries:
        if not isinstance(item, dict) or set(item) != {"repository_id", "member_id", "checkout", "ref", "base_sha", "scopes", "checks", "context_digest"}:
            raise ConfigurationError("environment registry entry is invalid")
        repository_id = _text(item["repository_id"], "registry repository_id", limit=128)
        member_id = _id(item["member_id"], "registry member_id")
        checkout = str(Path(_text(item["checkout"], "registry checkout", limit=1024)).expanduser().resolve())
        ref, base = safe_git_ref(item["ref"]), _sha(item["base_sha"], "registry base_sha")
        context = _digest(item["context_digest"], "registry context_digest")
        scopes, checks = item["scopes"], item["checks"]
        if not isinstance(scopes, list) or not scopes or not isinstance(checks, list) or not checks:
            raise ConfigurationError("registry scope/check grant is invalid")
        if repository_id in seen or member_id in members or checkout in checkouts:
            raise ConfigurationError("environment registry repository/member/checkout is ambiguous")
        seen.add(repository_id); members.add(member_id); checkouts.add(checkout)
        result.append({"repository_id": repository_id, "member_id": member_id, "checkout": checkout,
                       "ref": ref, "base_sha": base, "scopes": scopes, "checks": checks,
                       "context_digest": context})
    return result


def authority_export(value: Any) -> tuple[list[dict[str, Any]], dict[str, Any], str]:
    """Parse a versioned controller-owned authority projection.

    This is intentionally usable by the pure inspect boundary, but it is not
    durable authority by itself: confirmation asks the controller to recreate
    the same projection while holding its write transaction.
    """
    if not isinstance(value, dict) or set(value) != {"schema_version", "authority_id", "controller", "registry", "policy", "authority_digest"}:
        raise ConfigurationError("environment authority export is invalid")
    if value["schema_version"] != "1.0" or value["authority_id"] != "controller-environment-authority-v1":
        raise ConfigurationError("environment authority export version is invalid")
    controller = value["controller"]
    if not isinstance(controller, dict) or set(controller) != {"registry_version", "policy_version", "check_catalog_digest"}:
        raise ConfigurationError("environment authority controller projection is invalid")
    _text(controller["registry_version"], "environment authority registry version", limit=128)
    _text(controller["policy_version"], "environment authority policy version", limit=128)
    _digest(controller["check_catalog_digest"], "environment authority check catalog digest")
    if not isinstance(value["registry"], dict) or not isinstance(value["policy"], dict):
        raise ConfigurationError("environment authority facts are invalid")
    digest = _digest(value["authority_digest"], "environment authority digest")
    body = {key: value[key] for key in ("schema_version", "authority_id", "controller", "registry", "policy")}
    if digest != payload_sha256(body):
        raise ConfigurationError("environment authority digest does not match")
    entries = _registry_entries(value["registry"])
    # Reuse the policy parser below for one exact shape.
    policy = value["policy"]
    policy_keys = {"policy_id", "policy_digest", "qualification_requirements", "acceptance_criteria"}
    if set(policy) not in (policy_keys, policy_keys | {"check_catalog"}, policy_keys | {"check_catalog", "check_catalog_digest"}):
        raise ConfigurationError("environment policy is invalid")
    _id(policy["policy_id"], "environment policy_id"); _digest(policy["policy_digest"], "environment policy_digest")
    for field in ("qualification_requirements", "acceptance_criteria"):
        if not isinstance(policy[field], list) or not policy[field] or len(policy[field]) > 64:
            raise ConfigurationError("environment policy list is invalid")
        for item in policy[field]: _text(item, "environment policy value", limit=512)
    if "check_catalog" in policy:
        from .check_catalog import resolve
        catalog_digest, _ = resolve({"check_catalog": policy["check_catalog"]}, [])
        if "check_catalog_digest" in policy:
            if policy["check_catalog_digest"] != catalog_digest:
                raise ConfigurationError("environment check catalog digest does not match")
        else:
            policy = {**policy, "check_catalog_digest": catalog_digest,
                      "policy_digest": payload_sha256({"policy_digest": policy["policy_digest"], "check_catalog_digest": catalog_digest})}
    return entries, policy, digest


def registry_facts(registry_path: str | Path, policy_path: str | Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    registry = read_json_file(registry_path, label="environment registry")
    if "authority_digest" in registry:
        entries, policy, _ = authority_export(registry)
        # A supplied policy file may be retained for operator ergonomics, but
        # it cannot disagree with the digest-bound controller export.
        if policy_path is not None:
            supplied = read_json_file(policy_path, label="environment policy")
            if "authority_digest" in supplied:
                _, supplied, _ = authority_export(supplied)
            if supplied != policy:
                raise ConfigurationError("environment policy does not match authority export")
        return entries, policy
    policy = read_json_file(policy_path, label="environment policy")
    policy_keys = {"policy_id", "policy_digest", "qualification_requirements", "acceptance_criteria"}
    if set(policy) not in (policy_keys, policy_keys | {"check_catalog"}, policy_keys | {"check_catalog", "check_catalog_digest"}):
        raise ConfigurationError("environment policy is invalid")
    _id(policy["policy_id"], "environment policy_id"); _digest(policy["policy_digest"], "environment policy_digest")
    for field in ("qualification_requirements", "acceptance_criteria"):
        if not isinstance(policy[field], list) or not policy[field] or len(policy[field]) > 64:
            raise ConfigurationError("environment policy list is invalid")
        for item in policy[field]: _text(item, "environment policy value", limit=512)
    if "check_catalog" in policy:
        from .check_catalog import resolve
        catalog_digest, _ = resolve({"check_catalog": policy["check_catalog"]}, [])
        if "check_catalog_digest" in policy:
            if policy["check_catalog_digest"] != catalog_digest:
                raise ConfigurationError("environment check catalog digest does not match")
        else:
            policy = {**policy, "check_catalog_digest": catalog_digest,
                      "policy_digest": payload_sha256({"policy_digest": policy["policy_digest"], "check_catalog_digest": catalog_digest})}
    return _registry_entries(registry), policy


def _member_fact(raw: str | Path, registered: dict[str, dict[str, Any]], selected: set[str]) -> dict[str, Any]:
    source = Path(raw).expanduser()
    if source.is_symlink():
        raise ConfigurationError("selected checkout must not be a symlink")
    path = source.resolve(strict=True)
    if not path.is_dir():
        raise ConfigurationError("selected checkout must be a non-symlink directory")
    if str(path) in selected: raise ConfigurationError("selected checkout is duplicated")
    selected.add(str(path))
    entry = registered.get(str(path))
    if entry is None: raise ConfigurationError("selected checkout is not uniquely registered")
    device, inode = path.stat().st_dev, path.stat().st_ino
    facts = _checkout_git(path)
    head = _sha(facts["head_sha"], "checkout head")
    ref = facts["head_ref"]
    if ref is None or ref != entry["ref"]: raise ConfigurationError("selected checkout ref does not match registry")
    safe_git_ref(ref)
    dirty = facts["dirty"]
    if head != entry["base_sha"] or dirty: raise ConfigurationError("selected checkout base or cleanliness does not match registry")
    return {"member_id": entry["member_id"], "repository_id": entry["repository_id"],
            "path": str(path), "device": device, "inode": inode, "ref": ref,
            "base_sha": entry["base_sha"], "head_sha": head, "dirty": dirty,
            "context_digest": entry["context_digest"], "registry_digest": payload_sha256(entry),
            "scopes": entry["scopes"], "checks": entry["checks"]}


def _inspection_payload(directories: Sequence[str | Path], registry: list[dict[str, Any]], policy: dict[str, Any], *, attribute: Mapping[str, str] | None = None) -> dict[str, Any]:
    """``attribute`` (resolved checkout -> repository id) makes a failure a typed, path-free :class:`EnvironmentRepositoryRefused`; without it the old messages stand (command line)."""
    if not directories or len(directories) > 64:
        raise ConfigurationError("one to 64 selected directories are required")
    registered = {entry["checkout"]: entry for entry in registry}
    members: list[dict[str, Any]] = []
    selected: set[str] = set()
    for raw in directories:
        if attribute is None:
            members.append(_member_fact(raw, registered, selected))
            continue
        repository_id = attribute.get(str(Path(raw).expanduser()), "unknown")
        try:
            members.append(_member_fact(raw, registered, selected))
        except (ConfigurationError, OSError) as exc:
            raise EnvironmentRepositoryRefused.from_reader(repository_id, exc) from None
    members.sort(key=lambda item: item["member_id"])
    if len({item["member_id"] for item in members}) != len(members):
        raise ConfigurationError("registered checkout member identity is ambiguous")
    return {"members": members, "registry_digest": payload_sha256({"repositories": registry}),
            "policy": {"policy_id": policy["policy_id"], "policy_digest": policy["policy_digest"]},
            "policy_file_digest": payload_sha256(policy)}


@dataclass(frozen=True)
class EnvironmentInspection:
    envelope: dict[str, Any]
    @classmethod
    def from_object(cls, value: Any) -> "EnvironmentInspection":
        object_id, payload, digest = _envelope("environment-inspection", value)
        if object_id != _stable("inspection", payload): raise ConfigurationError("inspection ID is not stable")
        if set(payload) != {"members", "registry_digest", "policy", "policy_file_digest"}: raise ConfigurationError("inspection payload is invalid")
        _digest(payload["registry_digest"], "inspection registry_digest"); _digest(payload["policy_file_digest"], "inspection policy_file_digest")
        if not isinstance(payload["members"], list) or not payload["members"]: raise ConfigurationError("inspection members are invalid")
        member_ids: list[str] = []
        fields = {"member_id", "repository_id", "path", "device", "inode", "ref", "base_sha", "head_sha", "dirty", "context_digest", "registry_digest", "scopes", "checks"}
        for member in payload["members"]:
            if not isinstance(member, dict) or set(member) != fields: raise ConfigurationError("inspection member fields are invalid")
            member_ids.append(_id(member["member_id"], "inspection member_id")); _text(member["repository_id"], "inspection repository_id", limit=128)
            if not isinstance(member["path"], str) or not member["path"].startswith("/"): raise ConfigurationError("inspection path is invalid")
            if any(not isinstance(member[key], int) or isinstance(member[key], bool) or member[key] < 0 for key in ("device", "inode")): raise ConfigurationError("inspection device/inode is invalid")
            safe_git_ref(member["ref"]); _sha(member["base_sha"], "inspection base_sha"); _sha(member["head_sha"], "inspection head_sha")
            if not isinstance(member["dirty"], bool): raise ConfigurationError("inspection dirty is invalid")
            _digest(member["context_digest"], "inspection context digest"); _digest(member["registry_digest"], "inspection registry digest")
            if not isinstance(member["scopes"], list) or not member["scopes"] or not isinstance(member["checks"], list) or not member["checks"]: raise ConfigurationError("inspection grants are invalid")
        if member_ids != sorted(member_ids) or len(set(member_ids)) != len(member_ids): raise ConfigurationError("inspection member ordering is invalid")
        return cls(value)
    @property
    def digest(self) -> str: return self.envelope["payload_sha256"]


def inspect(directories: list[str | Path], *, registry_path: str | Path, policy_path: str | Path) -> EnvironmentInspection:
    registry, policy = registry_facts(registry_path, policy_path)
    payload = _inspection_payload(directories, registry, policy)
    return EnvironmentInspection.from_object(_wrap(_stable("inspection", payload), payload))


def reinspect(inspection: EnvironmentInspection, *, registry_path: str | Path, policy_path: str | Path) -> EnvironmentInspection:
    """Inspect again exactly what the preview named, from the registry's own checkouts (O4): a path the preview records that is not the registered checkout of its repository is never opened."""
    registry, policy = registry_facts(registry_path, policy_path)
    return _reinspect(inspection, registry, policy)


def _reinspect(inspection: EnvironmentInspection, registry: list[dict[str, Any]], policy: dict[str, Any], *, typed: bool = False) -> EnvironmentInspection:
    by_id = {entry["repository_id"]: entry for entry in registry}
    paths: list[str] = []
    for member in inspection.envelope["payload"]["members"]:
        entry = by_id.get(member["repository_id"])
        if entry is None or entry["checkout"] != member["path"]:
            raise ConfigurationError("environment preview facts changed; create a new preview")
        paths.append(entry["checkout"])
    names = {entry["checkout"]: entry["repository_id"] for entry in registry} if typed else None
    payload = _inspection_payload(paths, registry, policy, attribute=names)
    return EnvironmentInspection.from_object(_wrap(_stable("inspection", payload), payload))


def inspect_registered(repository_ids: list[str], export: Any) -> EnvironmentInspection:
    """Inspect the registered checkouts of ``repository_ids`` against the controller's own authority export (no caller path or file).  Any per-repository failure is a typed, path-free refusal."""
    registry, policy, _ = authority_export(export)
    if not isinstance(repository_ids, list) or not 1 <= len(repository_ids) <= 64 or len(set(repository_ids)) != len(repository_ids):
        raise ConfigurationError("one to 64 distinct registered repositories are required")
    by_id = {entry["repository_id"]: entry for entry in registry}
    for repository_id in repository_ids:
        if not isinstance(repository_id, str) or repository_id not in by_id:
            raise EnvironmentRepositoryRefused(repository_id if isinstance(repository_id, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}", repository_id) else "(unknown)", "not_registered")
    paths = [by_id[repository_id]["checkout"] for repository_id in repository_ids]
    payload = _inspection_payload(paths, registry, policy, attribute={path: repository_id for path, repository_id in zip(paths, repository_ids)})
    return EnvironmentInspection.from_object(_wrap(_stable("inspection", payload), payload))


def reinspect_registered(inspection: EnvironmentInspection, export: Any) -> EnvironmentInspection:
    """The controller's fresh inspection of the repositories a (client-held) preview names, resolved by repository id from the export (O4)."""
    registry, policy, _ = authority_export(export)
    return _reinspect(inspection, registry, policy, typed=True)


def _make_spec(inspection: EnvironmentInspection, policy: dict[str, Any], editable: dict[str, Any]) -> EnvironmentSpec:
    p = inspection.envelope["payload"]; members = p["members"]
    risk = editable.get("risk", "MEDIUM")
    if risk not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}: raise ConfigurationError("preview risk is invalid")
    requested_scopes, requested_checks = editable.get("scopes", {}), editable.get("checks", {})
    if not isinstance(requested_scopes, dict) or not isinstance(requested_checks, dict): raise ConfigurationError("preview scopes/checks are invalid")
    repositories, default_nodes = [], []
    for order, member in enumerate(members):
        member_id = member["member_id"]
        scopes = requested_scopes.get(member_id, member["scopes"])
        checks = requested_checks.get(member_id, member["checks"])
        if not isinstance(scopes, list) or not isinstance(checks, list) or not scopes or not checks:
            raise ConfigurationError("unknown scopes or checks require clarification")
        if any(item not in member["scopes"] for item in scopes) or any(item not in member["checks"] for item in checks):
            raise ConfigurationError("unknown scopes or checks require clarification")
        repositories.append({"member_id": member_id, "repository_id": member["repository_id"], "base_sha": member["base_sha"],
                             "ref_policy": {"kind": "PINNED_BASE", "ref": member["ref"]}, "scopes": scopes, "checks": checks})
        # A default preview declares no inter-repository dependency.  In
        # particular, ordering selected directories is not evidence of a
        # dependency and must never be invented by the preview layer.
        default_nodes.append({"node_id": "repo-" + member_id, "kind": "repository", "member_id": member_id,
                      "depends_on": [],
                      "inputs": ["brief"] if order == 0 else [], "outputs": ["output-" + member_id],
                      "scopes": scopes, "checks": checks, "order": order})
    nodes = editable.get("nodes", default_nodes)
    if not isinstance(nodes, list) or len(nodes) > 64:
        raise ConfigurationError("environment node proposal requires clarification")
    if "check_catalog" in policy:
        # P8-04 b1a-0/b1a-1c (O14): every check a member or node names must be a catalog check bound to that member's repository, refused here,
        # before any confirmation, in the catalog's own words (the spec id <member>/<name> is the catalog check <repository id>/<name>; R7-3).
        from .check_catalog import resolve_node_checks
        every = sorted({check for repository in repositories for check in repository["checks"]} |
                       {check for node in nodes if isinstance(node, dict) and isinstance(node.get("checks"), list) for check in node["checks"] if isinstance(check, str)})
        resolve_node_checks({"check_catalog": policy["check_catalog"]}, every, {item["member_id"]: item["repository_id"] for item in repositories})
    # Edges are a concise editable overlay, never a mechanism for hidden
    # graph expansion.  Every named node must already be in the proposal.
    edges = editable.get("edges", {})
    if not isinstance(edges, dict):
        raise ConfigurationError("environment edge proposal requires clarification")
    named = {item.get("node_id") for item in nodes if isinstance(item, dict)}
    if len(named) != len(nodes) or set(edges) - named:
        raise ConfigurationError("environment edge proposal requires clarification")
    if edges:
        rewritten = []
        for node in nodes:
            item = dict(node)
            if item["node_id"] in edges:
                if not isinstance(edges[item["node_id"]], list):
                    raise ConfigurationError("environment edge proposal requires clarification")
                item["depends_on"] = edges[item["node_id"]]
            rewritten.append(item)
        nodes = rewritten
    service_nodes = editable.get("service_nodes", [])
    resource_nodes = editable.get("resource_nodes", [])
    artifacts = editable.get("artifacts", ["output-" + m["member_id"] for m in members])
    acceptance = editable.get("acceptance_criteria", policy["acceptance_criteria"])
    qualifications = editable.get("qualification_requirements", policy["qualification_requirements"])
    if (not isinstance(acceptance, list) or not isinstance(qualifications, list)
            or not set(policy["acceptance_criteria"]).issubset(acceptance)
            or not set(policy["qualification_requirements"]).issubset(qualifications)):
        raise ConfigurationError("environment policy floor requires clarification")
    desired = {"policy": {**p["policy"], "ordering": "TOPOLOGICAL"},
               "repositories": repositories, "service_nodes": service_nodes, "resource_nodes": resource_nodes,
               "nodes": nodes, "artifacts": artifacts, "acceptance_criteria": acceptance, "risk": risk,
               "qualification_requirements": qualifications, "legacy_checks": []}
    # Portable desired state deliberately excludes path/device/inode and all
    # other host facts.  Every editable desired field participates in identity.
    environment_id = _stable("environment", desired)
    body = {"environment_id": environment_id, **desired}
    return EnvironmentSpec.from_object(_wrap(environment_id, body))


def _preview_id(inspection_digest: str, spec_digest: str, editable: Any, planner: Any, last_edit_digest: Any, description: str) -> str:
    identity = {"inspection": inspection_digest, "spec": spec_digest, "editable": editable, "planner": planner, "last_edit_digest": last_edit_digest}
    if description:
        identity["description"] = description      # only a present description changes the id, so an older preview keeps its own
    return _stable("preview", identity)


@dataclass(frozen=True)
class EnvironmentPreview:
    envelope: dict[str, Any]
    @classmethod
    def from_object(cls, value: Any) -> "EnvironmentPreview":
        object_id, payload, digest = _envelope("environment-preview", value)
        fields = {"inspection", "environment_spec", "presentation", "editable", "planner", "last_edit_digest"}
        # A preview made before R23-ENV-DESCRIPTION (or with no description) has no description field and verifies exactly as before.
        if set(payload) not in (fields, fields | {"description"}): raise ConfigurationError("preview payload is invalid")
        inspection = EnvironmentInspection.from_object(payload["inspection"])
        spec = EnvironmentSpec.from_object(payload["environment_spec"])
        planner = payload["planner"]
        if not isinstance(planner, dict) or set(planner) != {"planner_identity", "request_digest", "output_digest", "prompt_digest"}:
            raise ConfigurationError("preview planner evidence is invalid")
        _text(planner["planner_identity"], "preview planner identity", limit=256)
        for key in ("request_digest", "output_digest", "prompt_digest"): _digest(planner[key], "preview planner digest")
        if payload["last_edit_digest"] is not None: _digest(payload["last_edit_digest"], "preview last edit digest")
        if "description" in payload:
            description = payload["description"]
            if (not isinstance(description, str) or not description or bounded_description(description) != description
                    or planner["prompt_digest"] != normalized_prompt_digest(description)):
                raise ConfigurationError("preview description is invalid")
        if object_id != _preview_id(inspection.digest, spec.digest, payload["editable"], planner, payload["last_edit_digest"], payload.get("description", "")): raise ConfigurationError("preview ID is not stable")
        if payload["presentation"] != {"candidate_sha": None, "candidate_state": "NOT_CREATED", "integration_sha": None, "integration_state": "NOT_CREATED"}: raise ConfigurationError("preview candidate/integration presentation is invalid")
        _editable(payload["editable"], members={item["member_id"] for item in inspection.envelope["payload"]["members"]})
        # Bind every immutable inspection fact to exactly the desired member.
        members = {member["member_id"]: member for member in inspection.envelope["payload"]["members"]}
        repos = {repo["member_id"]: repo for repo in spec.envelope.payload["repositories"]}
        if set(members) != set(repos): raise ConfigurationError("preview repository member binding is invalid")
        for member_id, member in members.items():
            repo = repos[member_id]
            if (repo["repository_id"], repo["base_sha"], repo["ref_policy"]["ref"]) != (member["repository_id"], member["base_sha"], member["ref"]):
                raise ConfigurationError("preview immutable repository binding is invalid")
            if any(scope not in member["scopes"] for scope in repo["scopes"]) or any(check not in member["checks"] for check in repo["checks"]):
                raise ConfigurationError("preview repository grant exceeds inspection")
        return cls(value)
    @property
    def digest(self) -> str: return self.envelope["payload_sha256"]


def preview(inspection: EnvironmentInspection, *, policy_path: str | Path, editable: dict[str, Any] | None = None,
            prompt: str = "", planner_identity: str = _PLANNER_ID,
            last_edit_digest: str | None = None) -> EnvironmentPreview:
    _, policy = registry_facts_from_policy(policy_path)
    return preview_with_policy(inspection, policy, editable=editable, prompt=prompt, planner_identity=planner_identity, last_edit_digest=last_edit_digest)


def verify_preview_authority(previous: EnvironmentPreview, policy: dict[str, Any]) -> None:
    """O1: the preview's plan must be exactly what the controller builds from its inspection, its policy and its editable fields.

    Payload digests are plain SHA-256 that a client can recompute, so a digest match alone proves nothing about who made the plan.  One code path for the command line and the app."""
    payload = previous.envelope["payload"]
    inspection = EnvironmentInspection.from_object(payload["inspection"])
    if inspection.envelope["payload"]["policy"] != {"policy_id": policy["policy_id"], "policy_digest": policy["policy_digest"]} or inspection.envelope["payload"]["policy_file_digest"] != payload_sha256(policy):
        raise ConfigurationError(CHANGED_WORDS)
    try:
        rebuilt = _make_spec(inspection, policy, payload["editable"])
    except ConfigurationError:
        raise ConfigurationError(NOT_MADE_WORDS) from None
    expected = {"schema_version": rebuilt.envelope.schema_version, "object_id": rebuilt.envelope.object_id, "payload": rebuilt.envelope.payload, "payload_sha256": rebuilt.digest}
    planner = payload["planner"]
    request = {"schema_version": "1.0", "planner_identity": planner["planner_identity"], "inspection_digest": inspection.digest,
               "prompt_digest": planner["prompt_digest"], "editable_fields": sorted(_EDITABLE)}
    if (canonical_json_bytes(payload["environment_spec"]) != canonical_json_bytes(expected)
            or planner["request_digest"] != payload_sha256(request) or planner["output_digest"] != payload_sha256(payload["editable"])):
        raise ConfigurationError(NOT_MADE_WORDS)


def preview_with_policy(inspection: EnvironmentInspection, policy: dict[str, Any], *, editable: dict[str, Any] | None = None,
                        prompt: str = "", planner_identity: str = _PLANNER_ID, last_edit_digest: str | None = None) -> EnvironmentPreview:
    if inspection.envelope["payload"]["policy"] != {"policy_id": policy["policy_id"], "policy_digest": policy["policy_digest"]}:
        raise ConfigurationError("environment policy facts changed; reinspect before preview")
    # An omitted proposal means the deterministic generated baseline, not an
    # unbounded inferred plan.  The lower-level planner helper retains its
    # explicit clarification result for callers that ask it to plan.
    # R23-ENV-DESCRIPTION: the description is bounded and redacted once, here; the planner fingerprint is of that kept text, and the text itself goes with the plan.
    description = bounded_description(prompt)
    result = bounded_planner_result(inspection, prompt=description, planner_identity=planner_identity, proposal={} if editable is None else editable)
    if result["status"] != "PROPOSAL":
        raise ConfigurationError("environment proposal needs clarification")
    edit = result["proposal"]
    spec = _make_spec(inspection, policy, edit)
    payload = {"inspection": inspection.envelope, "environment_spec": spec.envelope.__dict__ if False else {"schema_version": spec.envelope.schema_version, "object_id": spec.envelope.object_id, "payload": spec.envelope.payload, "payload_sha256": spec.digest},
               "presentation": {"candidate_sha": None, "candidate_state": "NOT_CREATED", "integration_sha": None, "integration_state": "NOT_CREATED"}, "editable": edit,
               "planner": {key: result["planner"][key] for key in ("planner_identity", "request_digest", "output_digest", "prompt_digest")},
               "last_edit_digest": last_edit_digest}
    if description:
        payload["description"] = description
    return EnvironmentPreview.from_object(_wrap(_preview_id(inspection.digest, spec.digest, edit, payload["planner"], last_edit_digest, description), payload))


def registry_facts_from_policy(policy_path: str | Path) -> tuple[None, dict[str, Any]]:
    return policy_facts(read_json_file(policy_path, label="environment policy"))


def policy_facts(policy: dict[str, Any]) -> tuple[None, dict[str, Any]]:
    """Validate and normalise a policy object (a policy file's body, or an authority export's policy) exactly as the file reader does."""
    if not isinstance(policy, dict):
        raise ConfigurationError("environment policy is invalid")
    if "authority_digest" in policy:
        _, policy, _ = authority_export(policy)
    policy_keys = {"policy_id", "policy_digest", "qualification_requirements", "acceptance_criteria"}
    if set(policy) not in (policy_keys, policy_keys | {"check_catalog"}, policy_keys | {"check_catalog", "check_catalog_digest"}): raise ConfigurationError("environment policy is invalid")
    _id(policy["policy_id"], "environment policy_id"); _digest(policy["policy_digest"], "environment policy_digest")
    for field in ("qualification_requirements", "acceptance_criteria"):
        if not isinstance(policy[field], list) or not policy[field] or len(policy[field]) > 64: raise ConfigurationError("environment policy list is invalid")
        for item in policy[field]: _text(item, "environment policy value", limit=512)
    if "check_catalog" in policy:
        from .check_catalog import resolve
        catalog_digest, _ = resolve({"check_catalog": policy["check_catalog"]}, [])
        if "check_catalog_digest" in policy:
            if policy["check_catalog_digest"] != catalog_digest:
                raise ConfigurationError("environment check catalog digest does not match")
        else:
            policy = {**policy, "check_catalog_digest": catalog_digest,
                      "policy_digest": payload_sha256({"policy_digest": policy["policy_digest"], "check_catalog_digest": catalog_digest})}
    return None, policy


@dataclass(frozen=True)
class EnvironmentEdit:
    envelope: dict[str, Any]
    @classmethod
    def from_object(cls, value: Any) -> "EnvironmentEdit":
        object_id, payload, digest = _envelope("environment-edit", value)
        if set(payload) != {"preview_id", "preview_digest", "parent_edit_digest", "changes"}: raise ConfigurationError("edit payload is invalid")
        _id(payload["preview_id"], "edit preview_id"); _digest(payload["preview_digest"], "edit preview_digest")
        if payload["parent_edit_digest"] is not None: _digest(payload["parent_edit_digest"], "edit parent digest")
        _editable(payload["changes"])
        if object_id != _stable("edit", payload): raise ConfigurationError("edit ID is not stable")
        return cls(value)

    @property
    def digest(self) -> str:
        return self.envelope["payload_sha256"]


def edit(previous: EnvironmentPreview, changes: dict[str, Any], *, policy_path: str | Path) -> EnvironmentPreview:
    """Apply one canonical EnvironmentEdit-v1 envelope over prior editable state."""
    _, policy = registry_facts_from_policy(policy_path)
    return edit_with_policy(previous, changes, policy)


def edit_with_policy(previous: EnvironmentPreview, changes: dict[str, Any], policy: dict[str, Any]) -> EnvironmentPreview:
    verify_preview_authority(previous, policy)
    parent = previous.envelope["payload"]
    if set(changes) == {"schema_version", "object_id", "payload", "payload_sha256"}:
        envelope = EnvironmentEdit.from_object(changes)
        edit_payload = envelope.envelope["payload"]
        if (edit_payload["preview_id"], edit_payload["preview_digest"]) != (previous.envelope["object_id"], previous.digest):
            raise ConfigurationError("environment edit does not bind prior preview")
        if edit_payload["parent_edit_digest"] != parent["last_edit_digest"]:
            raise ConfigurationError("environment edit ancestry does not bind prior preview")
    else:
        edit_payload = {"preview_id": previous.envelope["object_id"], "preview_digest": previous.digest,
                        "parent_edit_digest": parent.get("last_edit_digest"), "changes": changes}
        envelope = EnvironmentEdit.from_object(_wrap(_stable("edit", edit_payload), edit_payload))
    immutable = previous.envelope["payload"]["inspection"]
    # Rebuild from original inspection; edits cannot name a replacement member,
    # environment, base/ref, registry, or policy identity.
    merged = {**parent["editable"], **edit_payload["changes"]}
    # The description is not an editable field: an edit keeps it as drafted (a preview made before R23-ENV-DESCRIPTION has none, and its edit is what it was).
    result = preview_with_policy(EnvironmentInspection.from_object(immutable), policy, editable=merged, prompt=parent.get("description", ""),
                                 planner_identity=parent["planner"]["planner_identity"], last_edit_digest=envelope.digest)
    # The edit identity is retained in the new preview's editable-state digest
    # evidence without granting it any authority over host facts.
    return result
