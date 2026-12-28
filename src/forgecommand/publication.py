"""Pure Slice-7 local manual-publication plan contracts.

The controller renders these values for an operator only; it never executes
the push step in this module or elsewhere in Slice 7.
"""
from __future__ import annotations

import hashlib
import re
import shlex
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import unquote, urlparse

from .environment_contracts import canonical_json_bytes, safe_git_ref
from .errors import ConfigurationError

_REMOTE = re.compile(r"[A-Za-z0-9._-]{1,64}\Z")
_SHA = re.compile(r"[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?\Z")


def digest(value: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def remote_url_digest(value: str) -> str:
    """Digest the exact UTF-8 URL bytes printed by `git remote get-url`."""
    if not isinstance(value, str):
        raise ConfigurationError("publication remote URL is invalid")
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def local_publication_target(value: str) -> str | None:
    """Return one canonical local authority path, never a relative alias.

    The caller still has to establish that this is the exact registered remote
    and that it is a bare repository.  Rejecting aliases and symlink spellings
    here means a later exact-ref probe has a stable direct target to execute.
    """
    if not isinstance(value, str):
        return None
    parsed = urlparse(value)
    if parsed.scheme == "file":
        if parsed.netloc not in {"", "localhost"} or parsed.params or parsed.query or parsed.fragment:
            return None
        path = Path(unquote(parsed.path))
    elif not parsed.scheme:
        path = Path(value)
    else:
        return None
    if not path.is_absolute():
        return None
    try:
        resolved = path.resolve(strict=True)
    except OSError:
        return None
    if path != resolved:
        return None
    return str(resolved)


def validate_target(*, remote: str, ref: str, expected_ref_sha: str, default_ref: str) -> str | None:
    if not isinstance(remote, str) or not _REMOTE.fullmatch(remote) or remote.startswith("-"):
        raise ConfigurationError("publication remote alias is invalid")
    if not isinstance(ref, str) or ref.startswith("-") or not ref.startswith("refs/heads/") or ref == default_ref:
        raise ConfigurationError("publication target ref must be an explicit non-default branch ref")
    try:
        safe_git_ref(ref)
    except ConfigurationError as exc:
        raise ConfigurationError("publication target ref is invalid") from exc
    if not re.fullmatch(r"refs/heads/[A-Za-z0-9][A-Za-z0-9._/-]{0,191}", ref) or ".." in ref or any(token in ref for token in ("*", "?", "[", "HEAD", "--")):
        raise ConfigurationError("publication target ref is unsafe")
    if expected_ref_sha == "ABSENT":
        return None
    if not isinstance(expected_ref_sha, str) or not _SHA.fullmatch(expected_ref_sha):
        raise ConfigurationError("publication expected ref SHA must be ABSENT or an exact SHA")
    return expected_ref_sha.lower()


def command_bundle(*, checkout: str, candidate_worktree: str, integration_worktree: str, remote: str,
                   integration_sha: str, candidate_sha: str, base_sha: str, remote_url_digest: str, target_ref: str, expected_ref_sha: str,
                   default_ref: str, default_sha: str, expires_at: str) -> list[dict[str, Any]]:
    expected = validate_target(remote=remote, ref=target_ref, expected_ref_sha=expected_ref_sha, default_ref=default_ref)
    push = ["git", "-C", checkout, "push", "--porcelain", "--", remote, f"{integration_sha}:{target_ref}"]
    return [
        {"kind": "ASSERT_NOT_EXPIRED", "expires_at": expires_at},
        {"kind": "ASSERT_LOCAL_FACTS", "checkout": checkout, "candidate_worktree": candidate_worktree,
         "integration_worktree": integration_worktree, "default_ref": default_ref, "default_sha": default_sha,
         "base_sha": base_sha, "candidate_sha": candidate_sha, "integration_sha": integration_sha, "remote_url_digest": remote_url_digest},
        {"kind": "ASSERT_REMOTE_REF", "remote": remote, "ref": target_ref,
         "expected_ref_sha": "ABSENT" if expected is None else expected},
        {"kind": "PUSH_EXACT_REF", "argv": push},
    ]


def render_commands(bundle: list[dict[str, Any]]) -> str:
    """Render copyable POSIX text only from the typed, already-validated bundle."""
    if not isinstance(bundle, list) or [step.get("kind") for step in bundle] != [
        "ASSERT_NOT_EXPIRED", "ASSERT_LOCAL_FACTS", "ASSERT_REMOTE_REF", "PUSH_EXACT_REF",
    ]:
        raise ConfigurationError("publication command bundle is invalid")
    push = bundle[-1].get("argv")
    if not isinstance(push, list) or any(not isinstance(item, str) for item in push):
        raise ConfigurationError("publication push argv is invalid")
    expiry, local, remote = bundle[0], bundle[1], bundle[2]
    expected_push = ["git", "-C", local.get("checkout"), "push", "--porcelain", "--", remote.get("remote"), f"{local.get('integration_sha')}:{remote.get('ref')}"]
    required_local = {"kind", "checkout", "candidate_worktree", "integration_worktree", "default_ref", "default_sha", "base_sha", "candidate_sha", "integration_sha", "remote_url_digest"}
    if set(local) != required_local or push != expected_push or set(remote) != {"kind", "remote", "ref", "expected_ref_sha"}:
        raise ConfigurationError("publication command bundle substitutions are invalid")
    def q(value: str) -> str: return shlex.quote(value)
    remote_lookup = ["git", "-C", local["checkout"], "ls-remote", "--refs", remote["remote"], remote["ref"]]
    expected = remote["expected_ref_sha"]
    assertion = "[ -z \"$publication_ref\" ]" if expected == "ABSENT" else "[ \"$publication_ref\" = " + q(expected + "\t" + remote["ref"]) + " ]"
    return "\n".join([
        "set -eu", "[ \"$(date -u +%s)\" -le \"$(date -u -d " + q(expiry["expires_at"]) + " +%s)\" ]",
        "[ \"$(git -C " + q(local["checkout"]) + " rev-parse --verify " + q(local["default_ref"] + "^{commit}") + ")\" = " + q(local["default_sha"]) + " ]",
        "[ \"$(git -C " + q(local["checkout"]) + " status --porcelain)\" = '' ]",
        "[ \"$(git -C " + q(local["checkout"]) + " remote get-url " + q(remote["remote"]) + " | tr -d '\\n' | sha256sum | awk '{print $1}')\" = " + q(local["remote_url_digest"]) + " ]",
        "[ \"$(git -C " + q(local["candidate_worktree"]) + " rev-parse --verify HEAD)\" = " + q(local["candidate_sha"]) + " ]",
        "[ \"$(git -C " + q(local["candidate_worktree"]) + " status --porcelain)\" = '' ]",
        "[ \"$(git -C " + q(local["integration_worktree"]) + " rev-parse --verify HEAD)\" = " + q(local["integration_sha"]) + " ]",
        "[ \"$(git -C " + q(local["integration_worktree"]) + " status --porcelain)\" = '' ]",
        "git -C " + q(local["checkout"]) + " cat-file -e " + q(local["base_sha"] + "^{commit}"),
        "git -C " + q(local["checkout"]) + " cat-file -e " + q(local["candidate_sha"] + "^{commit}"),
        "git -C " + q(local["checkout"]) + " cat-file -e " + q(local["integration_sha"] + "^{commit}"),
        "git -C " + q(local["checkout"]) + " merge-base --is-ancestor " + q(local["candidate_sha"]) + " " + q(local["integration_sha"]),
        "publication_ref=$(" + " ".join(q(item) for item in remote_lookup) + ")",
        assertion,
        " ".join(q(item) for item in push),
    ])


def build_plan(facts: Mapping[str, Any], *, remote: str, target_ref: str, expected_ref_sha: str,
               actor: str, now: datetime) -> dict[str, Any]:
    if now.tzinfo is None:
        raise ConfigurationError("publication plan timestamp must be timezone-aware")
    default_ref, default_sha = str(facts["local_default_ref"]), str(facts["local_default_sha"])
    normalized_expected = validate_target(remote=remote, ref=target_ref, expected_ref_sha=expected_ref_sha, default_ref=default_ref)
    planned_at = now.astimezone(UTC).isoformat(timespec="seconds")
    expires_at = (now.astimezone(UTC) + timedelta(minutes=60)).isoformat(timespec="seconds")
    bundle = command_bundle(checkout=str(facts["checkout"]), candidate_worktree=str(facts["candidate_worktree"]), integration_worktree=str(facts["integration_worktree"]), remote=remote, integration_sha=str(facts["integration_sha"]), candidate_sha=str(facts["candidate_sha"]), base_sha=str(facts["base_sha"]), remote_url_digest=str(facts["expected_remote_url_digest"]),
                            target_ref=target_ref, expected_ref_sha="ABSENT" if normalized_expected is None else normalized_expected,
                            default_ref=default_ref, default_sha=default_sha, expires_at=expires_at)
    commands = digest(bundle)
    checklist = digest({"required_checks": facts["required_checks"], "integration_checks": facts["integration_checks"]})
    change = digest({"base_sha": facts["base_sha"], "candidate_sha": facts["candidate_sha"], "integration_sha": facts["integration_sha"]})
    evidence = digest({key: facts[key] for key in sorted(facts) if key not in {"checkout", "required_checks", "integration_checks"}})
    body = {"schema_version": "1.0", **dict(facts), "actor": actor, "planned_at": planned_at,
            "expires_at": expires_at, "remote": remote, "target_ref": target_ref,
            "expected_ref_sha": "ABSENT" if normalized_expected is None else normalized_expected,
            "command_bundle": bundle, "command_digest": commands, "checklist_digest": checklist,
            "change_digest": change, "evidence_digest": evidence,
            "local_state": "COMPLETE_LOCALLY", "publication_state": "NOT_PUBLISHED", "confirmation_required": True}
    plan_digest = digest(body)
    plan_id = "publication-plan-" + plan_digest[:32]
    return {**body, "plan_id": plan_id, "plan_digest": plan_digest}


def validate_plan(plan: Any) -> dict[str, Any]:
    if not isinstance(plan, dict) or plan.get("schema_version") != "1.0":
        raise ConfigurationError("publication plan is malformed")
    required = {"schema_version","execution_id","environment_id","node_id","member_id","task_id","attempt_id","repository_id","base_sha","candidate_sha","integration_job_id","integration_sha","review_invocation_id","review_invocation_digest","integration_evidence_digest","checkout","candidate_worktree","integration_worktree","local_default_ref","local_default_sha","expected_remote_url_digest","required_checks","integration_checks","actor","planned_at","expires_at","remote","target_ref","expected_ref_sha","command_bundle","command_digest","checklist_digest","change_digest","evidence_digest","local_state","publication_state","confirmation_required","plan_id","plan_digest"}
    if set(plan) != required:
        raise ConfigurationError("publication plan fields are invalid")
    expected = {key: value for key, value in plan.items() if key not in {"plan_id", "plan_digest"}}
    if not isinstance(plan.get("plan_digest"), str) or digest(expected) != plan["plan_digest"]:
        raise ConfigurationError("publication plan digest is invalid")
    if plan.get("plan_id") != "publication-plan-" + plan["plan_digest"][:32]:
        raise ConfigurationError("publication plan identity is invalid")
    validate_target(remote=plan.get("remote"), ref=plan.get("target_ref"), expected_ref_sha=plan.get("expected_ref_sha"), default_ref=plan.get("local_default_ref"))
    expected_bundle = command_bundle(checkout=plan.get("checkout"), candidate_worktree=plan.get("candidate_worktree"), integration_worktree=plan.get("integration_worktree"), remote=plan["remote"], integration_sha=plan.get("integration_sha"), candidate_sha=plan.get("candidate_sha"), base_sha=plan.get("base_sha"), remote_url_digest=plan.get("expected_remote_url_digest"),
                   target_ref=plan["target_ref"], expected_ref_sha=plan["expected_ref_sha"], default_ref=plan["local_default_ref"],
                   default_sha=plan.get("local_default_sha"), expires_at=plan.get("expires_at"))
    if plan["command_bundle"] != expected_bundle or plan["command_digest"] != digest(expected_bundle) or plan["local_state"] != "COMPLETE_LOCALLY" or plan["publication_state"] != "NOT_PUBLISHED" or plan["confirmation_required"] is not True:
        raise ConfigurationError("publication plan command binding is invalid")
    return plan
