"""Pre-approved plan templates for an automation principal (FC-21.1, D-059, ECO-D-003).

An automation principal may hold the scope ``job:submit``.  The scope alone starts nothing: it is bound to a **plan template**, a stored set of bounds that a person with the approve level on the
project confirmed once.  A template names the automation principal, one registered repository or one repository group, the highest risk, the paths the work may change, the checks every plan must
run, the highest capability tier, the most tasks, an expiry and a description.  This module owns:

* the **specification** and its plain-words validation (``validate_spec``), one digest for the canonical text (``spec_digest``);
* the two pure **admission** checks that the job intent of FC-21.2 will call: ``admission`` (is this template still in force for this principal, target and risk?) and ``plan_admission`` (does
  this planned work stay inside the template?).  Both return a list of plain refusal sentences; an empty list means admitted, and anything unknown or unreadable is a refusal;
* the database-backed ``PlanTemplates`` store: ``set`` and ``revoke`` (called by the intents ``plan_template.set`` and ``plan_template.revoke``), ``latest``, ``list``, ``facts`` and ``judge``.

**Authority.**  A confirmed template lets an automation principal dispatch work without a person confirming the plan, so it is an authority grant.  It lives in an append-only ledger
(``plan_templates`` and ``plan_template_events``, migration 062), never in the settings document, so a settings export and import can never carry one.  Every change is a new version that needs a
new confirmation, and a higher version supersedes the lower implicitly.  ``judge`` re-reads everything at every call, inside the caller's transaction, with no cache: a revoked or expired
template, a confirmer who lost the approve level (or whose account is disabled or removed), a group whose members changed, or a principal without an active ``job:submit`` token is refused on the very
next call.  A template confirmed at the workstation (a local principal) stays in force until it is revoked or expires.  A template confirmed by a device that belonged to no account is in force only
while no account exists at all (the interim rule of D-032); once accounts exist it fails closed.

Nothing here dispatches work, reaches the network or reads a model, a worker or a repository.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any, Callable, Iterable, Mapping, Sequence

from . import __version__, time_words
from . import accounts as acc
from . import plan_checks, request_authority, scope
from .capabilities import TIER_ORDER, is_known_tier, normalize_tier
from .errors import ConductorError
from .groups import GroupError, Groups, clean_group_id
from .security import looks_secret
from .work_plans import RISKS

POLICY = "plan-templates-1"
JOB_SUBMIT = "job:submit"
SPEC_FIELDS = ("principal_id", "target", "risk_ceiling", "write_scope", "required_checks", "max_tier", "max_tasks", "expires_at", "description")
MAX_SPEC_BYTES = 16_384
MAX_WRITE_SCOPES = 50
MAX_SCOPE_LENGTH = 200
MAX_CHECKS = 20
MAX_CHECK_LENGTH = 300
MAX_TASKS = 32
MAX_DESCRIPTION = 500
MAX_REASON = 500
MAX_LIFETIME_DAYS = 366      # the token maximum
TEMPLATE_ID = re.compile(r"^pt-[0-9a-f]{16}$")
NEW = "new"
_PRINCIPAL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
_REPOSITORY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
_META = re.compile(r"[*?\[]")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
EXAMPLE_COMMAND = "forgecommand plan-template list"


class PlanTemplateError(ConductorError):
    """A plain refusal about a plan template; nothing was changed."""


class PlanTemplateInvalid(PlanTemplateError):
    """The specification (or a request about one) is not acceptable."""


# ====================================================================================================== time and digests
def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="seconds")


def _parse_time(value: Any) -> datetime | None:
    """An ISO 8601 timestamp with a time zone as UTC, or ``None`` when it is anything else (the caller decides how to fail)."""
    if not isinstance(value, str) or not 10 <= len(value) <= 40:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return None if parsed.tzinfo is None else parsed.astimezone(UTC)


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def spec_digest(spec: Mapping[str, Any]) -> str:
    """The SHA-256 of the canonical specification (sorted keys, no spaces); what a person confirms."""
    return hashlib.sha256(canonical_json(spec).encode("utf-8")).hexdigest()


# ====================================================================================================== the specification
def _text(value: Any, where: str, *, limit: int, secret_ok: bool = False) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PlanTemplateInvalid(f"{where} must be non-empty text. Nothing was saved.")
    if len(value) > limit:
        raise PlanTemplateInvalid(f"{where} is longer than {limit} characters. Shorten it. Nothing was saved.")
    if _CONTROL.search(value):
        raise PlanTemplateInvalid(f"{where} contains a control character. Use plain text. Nothing was saved.")
    if not secret_ok and looks_secret(value):
        raise PlanTemplateInvalid(f"{where} looks like it holds a secret (a key, token or password), so nothing was saved and the value is not repeated here. A template never holds a secret.")
    return value


def _shown(value: Any, limit: int = 60) -> str:
    """A short quoted copy of a value for a message, or a plain stand-in when it could be a secret pasted by mistake."""
    text = value if isinstance(value, str) else type(value).__name__
    return "(not repeated here)" if looks_secret(text) else repr(text[:limit])


def validate_target(value: Any) -> dict[str, str]:
    """``{"repository_id": ...}`` or ``{"group_id": ...}``, exactly one of the two."""
    if not isinstance(value, Mapping) or len(value) != 1 or next(iter(value)) not in {"repository_id", "group_id"}:
        raise PlanTemplateInvalid("The template's target names exactly one registered repository (repository_id) or one repository group (group_id), for example "
                                  "{\"repository_id\": \"example-project\"}. Nothing was saved.")
    key, item = next(iter(value.items()))
    if key == "repository_id":
        if not isinstance(item, str) or not _REPOSITORY.fullmatch(item):
            raise PlanTemplateInvalid(f"The repository id {_shown(item)} is not a repository id: use up to 200 letters, digits and . _ / - (for example example-project). Nothing was saved.")
        if looks_secret(item):
            raise PlanTemplateInvalid("The repository id looks like it holds a secret, so nothing was saved and the value is not repeated here.")
        return {"repository_id": item}
    try:
        return {"group_id": clean_group_id(item)}
    except GroupError as exc:
        raise PlanTemplateInvalid(str(exc)) from None


def validate_spec(spec: Any, now: datetime) -> dict[str, Any]:
    """The canonical form of a specification, or a ``PlanTemplateInvalid`` in plain words.  Pure: it reads no state (the principal and the target are looked up by ``PlanTemplates.check_state``).

    Every field is required and an unknown field is refused.  The tier is stored spelled canonically; the expiry is stored as UTC to the second; everything else is kept exactly as written."""
    if not isinstance(spec, Mapping):
        raise PlanTemplateInvalid("The template specification must be a JSON object. Nothing was saved.")
    missing, extra = [name for name in SPEC_FIELDS if name not in spec], sorted(str(name)[:40] for name in set(spec) - set(SPEC_FIELDS))
    if missing or extra:
        raise PlanTemplateInvalid("The template specification " + (f"is missing: {', '.join(missing)}. " if missing else "") + (f"has unsupported field(s): {', '.join(extra)}. " if extra else "")
                                  + f"Every one of these is required: {', '.join(SPEC_FIELDS)}. Nothing was saved.")
    principal = spec["principal_id"]
    if not isinstance(principal, str) or not _PRINCIPAL.fullmatch(principal) or principal.startswith("local:") or looks_secret(principal):
        raise PlanTemplateInvalid("principal_id must name an automation principal: letters, digits and . _ : @ - (up to 128 characters), not starting with 'local:'. Nothing was saved.")
    target = validate_target(spec["target"])
    risk = spec["risk_ceiling"]
    if risk not in RISKS:
        raise PlanTemplateInvalid(f"risk_ceiling must be one of: {', '.join(RISKS)}. Nothing was saved.")
    patterns = spec["write_scope"]
    if not isinstance(patterns, list) or not 1 <= len(patterns) <= MAX_WRITE_SCOPES:
        raise PlanTemplateInvalid(f"write_scope is a list of 1 to {MAX_WRITE_SCOPES} paths or path patterns that the work may change, for example src/**. Nothing was saved.")
    for pattern in patterns:
        _text(pattern, "A write_scope path", limit=MAX_SCOPE_LENGTH)
        try:
            scope.validate_scope_pattern(pattern)
        except ConductorError as exc:
            raise PlanTemplateInvalid(f"The write_scope path {_shown(pattern, 80)} is not allowed: {str(exc)[:200]}. Use paths relative to the repository root, with no '..' and no leading '/'. Nothing was saved.") from None
    checks = spec["required_checks"]
    if not isinstance(checks, list) or len(checks) > MAX_CHECKS:
        raise PlanTemplateInvalid(f"required_checks is a list of at most {MAX_CHECKS} checks every plan must run (it may be empty). Nothing was saved.")
    for check in checks:
        _text(check, "A required check", limit=MAX_CHECK_LENGTH)
        problem = plan_checks.problem_with(check)
        if problem is not None:
            fixed = plan_checks.normalise_check(check)
            hint = f" Write it as `{fixed}`." if fixed != check and plan_checks.problem_with(fixed) is None else f" The sandbox can run: {plan_checks.allowed_words()}."
            raise PlanTemplateInvalid(f"The required check `{check[:120]}` cannot run in the sandbox ({problem}), so a plan could never meet it.{hint} Nothing was saved.")
    if not isinstance(spec["max_tier"], str) or not is_known_tier(spec["max_tier"]):
        raise PlanTemplateInvalid(f"max_tier must be one of: {', '.join(TIER_ORDER)}. Nothing was saved.")
    tasks = spec["max_tasks"]
    if isinstance(tasks, bool) or not isinstance(tasks, int) or not 1 <= tasks <= MAX_TASKS:
        raise PlanTemplateInvalid(f"max_tasks must be a whole number from 1 to {MAX_TASKS}. Nothing was saved.")
    expires = _parse_time(spec["expires_at"])
    if expires is None:
        raise PlanTemplateInvalid("expires_at must be an ISO 8601 timestamp with a time zone, for example 2026-12-31T00:00:00Z. Nothing was saved.")
    if expires <= now:
        raise PlanTemplateInvalid("expires_at is not in the future, so the template would be expired already. Choose a later time. Nothing was saved.")
    if expires > now + timedelta(days=MAX_LIFETIME_DAYS):
        raise PlanTemplateInvalid(f"expires_at is more than {MAX_LIFETIME_DAYS} days away, which is the longest an access token can last. Choose an earlier time; a template can be confirmed again later. Nothing was saved.")
    description = _text(spec["description"], "description", limit=MAX_DESCRIPTION)
    canonical = {"principal_id": principal, "target": target, "risk_ceiling": risk, "write_scope": list(patterns), "required_checks": list(checks), "max_tier": normalize_tier(spec["max_tier"]),
                 "max_tasks": tasks, "expires_at": _iso(expires), "description": description}
    if len(canonical_json(canonical).encode("utf-8")) > MAX_SPEC_BYTES:
        raise PlanTemplateInvalid(f"The template specification is larger than {MAX_SPEC_BYTES} bytes. Use fewer or shorter paths and checks. Nothing was saved.")
    return canonical


def _brief(value: Any, limit: int = 120) -> str:
    text = canonical_json(value) if not isinstance(value, str) else value
    return text if len(text) <= limit else text[:limit - 3] + "..."


def clean_reason(value: Any) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_REASON or _CONTROL.search(value):
        raise PlanTemplateInvalid(f"A revocation needs a reason of 1 to {MAX_REASON} characters of plain text. Nothing was changed.")
    if looks_secret(value):
        raise PlanTemplateInvalid("The reason looks like it holds a secret, so nothing was changed and the value is not repeated here.")
    return value.strip()


def target_of(spec_or_row: Mapping[str, Any]) -> tuple[str, str]:
    """``(kind, id)`` of a specification's target (``repository`` or ``group``)."""
    target = spec_or_row["target"]
    return ("repository", str(target["repository_id"])) if "repository_id" in target else ("group", str(target["group_id"]))


def _where(kind: str, target_id: str) -> str:
    return target_id if kind == "repository" else f"every repository in the group {target_id}"


def _on(kind: str, target_id: str) -> str:
    return target_id if kind == "repository" else f"the group {target_id}"


# ====================================================================================================== pure admission
def spec_of(row: Mapping[str, Any]) -> dict[str, Any] | None:
    """The specification kept in a stored row, or ``None`` when it cannot be read as one (the caller refuses)."""
    try:
        spec = json.loads(str(row["spec_json"]))
    except (KeyError, TypeError, ValueError):
        return None
    return spec if isinstance(spec, dict) and all(name in spec for name in SPEC_FIELDS) else None


def _row_target(row: Mapping[str, Any]) -> tuple[str, str]:
    return str(row["target_kind"]), str(row["target_id"])


def admission(template_row: Mapping[str, Any] | None, revocations: Iterable[Mapping[str, Any]], now: datetime, *, principal_id: str, target: Mapping[str, str], risk: str,
              confirmer_ok: bool, current_members: Sequence[str] | None, active_job_token: bool) -> list[str]:
    """Is this stored template version in force for this principal, target and risk right now?  Returns the refusal sentences; an empty list means admitted.

    ``template_row`` is the version asked for (a row of ``plan_templates``, with ``latest_version`` set to the newest version of the template: a lower one is superseded).  ``revocations`` are the
    events of the template.  ``confirmer_ok`` is whether the person who confirmed it still holds approve (``PlanTemplates.confirmer_in_force``); ``current_members`` the repositories the target holds
    now (``None`` or empty when it is gone); ``active_job_token`` whether the principal has an active token with ``job:submit``.  Every input is judged; an input that is missing or unreadable is a
    refusal, never a pass, and nothing that fails is hidden by an earlier failure."""
    if template_row is None:
        return ["There is no plan template with that id, so nothing can be admitted. Nothing was started. Check the template id with: " + EXAMPLE_COMMAND]
    try:
        tid, version = str(template_row["template_id"]), int(template_row["version"])
        kind, target_id = _row_target(template_row)
        confirmed_principal = str(template_row["principal_id"])
        expires = _parse_time(template_row["expires_at"])
        members = sorted(json.loads(str(template_row["member_ids_json"])))
        spec = spec_of(template_row)
        latest = template_row["latest_version"] if "latest_version" in template_row.keys() else None
    except (KeyError, TypeError, ValueError):
        return ["The stored plan template cannot be read safely, so it cannot be used. Nothing was started. Ask a person with approve on the project to confirm a new template."]
    where, on = _where(kind, target_id), _on(kind, target_id)
    ask = f"Ask a person with approve on {where} to confirm"
    out: list[str] = []
    if spec is None or expires is None or not isinstance(latest, int) or isinstance(latest, bool):
        return [f"The stored plan template {tid} cannot be read safely, so it cannot be used. Nothing was started. {ask} a new template."]
    if any(int(event.get("version", -1)) == version for event in revocations if event.get("event_type", "REVOKED") == "REVOKED"):
        out.append(f"Template {tid} (version {version}) was revoked, so it can no longer be used. Nothing was started. {ask} a new template, then try again.")
    if latest > version:
        out.append(f"Version {version} of template {tid} was replaced by version {latest}, and only the newest version can be used, because every change needs a person's new confirmation. "
                   f"Nothing was started. Use the newest version of the template.")
    if expires <= now:
        out.append(f"Template {tid} expired on {time_words.words(template_row['expires_at'], exact=True)}, so it no longer lets {confirmed_principal} submit work. Nothing was started. {ask} a new template with a later expiry.")
    if confirmed_principal != principal_id:
        out.append(f"Template {tid} is for the automation principal {confirmed_principal}, not {principal_id}. Nothing was started. Use a template that was confirmed for {principal_id}, or {ask[0].lower() + ask[1:]} one.")
    asked = tuple(target.items())
    if asked != ((("repository_id" if kind == "repository" else "group_id"), target_id),):
        shown = ", ".join(f"{key} {str(value)[:80]}" for key, value in asked) or "no target"
        out.append(f"Template {tid} covers {on}, but this job is for {shown}. Nothing was started. Use a template that covers it, or {ask[0].lower() + ask[1:]} one for it.")
    if risk not in RISKS:
        out.append(f"This job does not give a risk level that is one of {', '.join(RISKS)}, so it cannot be compared with template {tid}. Nothing was started. Give the job a risk level.")
    elif RISKS.index(risk) > RISKS.index(str(spec["risk_ceiling"])):
        out.append(f"This job asks for {risk} risk, but template {tid} allows at most {spec['risk_ceiling']}. Nothing was started. {ask} a template with a higher ceiling, or lower the job's risk.")
    if confirmer_ok is not True:
        out.append(f"The person who confirmed template {tid} no longer holds approve on {where}, or their account is disabled or removed, so the template is no longer in force. "
                   f"Nothing was started. {ask} it again.")
    if not current_members:
        out.append(f"{on[0].upper() + on[1:]} is no longer registered or has no repositories, so what template {tid} covers is gone. Nothing was started. {ask} a new template for what is registered now.")
    elif sorted(current_members) != members:
        out.append(f"The repositories in {on} changed since template {tid} was confirmed, so what the person approved is not what it covers now. Nothing was started. {ask} the template again.")
    if active_job_token is not True:
        out.append(f"{principal_id} has no active access token with the {JOB_SUBMIT} scope (it may be revoked, expired or lack the scope), so it cannot submit work. Nothing was started. "
                   "Ask an administrator to issue it a token (forgecommand token issue, with --kind automation and --scope job:submit).")
    return out


def _inside(path_pattern: str, allowed: Iterable[str]) -> bool:
    """Is every path that ``path_pattern`` could match inside one of the ``allowed`` patterns?  Sound and conservative: when it cannot be shown it is not inside.

    It uses the one scope matcher (``scope``): a literal path is matched with ``scope_matches_any``; a pattern is inside an allowed pattern that equals it, or whose last segment is ``**`` and
    whose earlier segments are literal and also lead the pattern, with at least one segment more (``src/**`` holds ``src/a/*.py`` and ``src/**/x.py`` but neither ``src`` nor ``lib/a``)."""
    if not scope.is_safe_path(path_pattern):
        return False
    if _META.search(path_pattern) is None:
        return scope.scope_matches_any(path_pattern, allowed)
    mine = path_pattern.split("/")
    for pattern in allowed:
        if pattern == path_pattern:
            return True
        if not scope.is_safe_path(pattern):
            continue
        theirs = pattern.split("/")
        prefix = theirs[:-1]
        if theirs[-1] == "**" and all(_META.search(part) is None for part in prefix) and len(mine) > len(prefix) and mine[:len(prefix)] == prefix:
            return True
    return False


_DOC_SUFFIXES = (".md", ".markdown", ".rst", ".adoc")


def _documentation_only(paths: Sequence[str]) -> bool:
    """Can this step change only documentation?  Judged from its ``write_scope``, which is enforced at run time, and failing closed.

    True only when every entry's final path component ends with a documentation suffix (``.md``, ``.markdown``, ``.rst``, ``.adoc``, any case), the entry has no ``..`` segment, and the final
    component is not a bare wildcard: ``docs/**`` and ``*`` match code too and are not documentation-only, while ``docs/**/*.md`` is.  A step that is not documentation-only must carry every
    required check itself (``plan_admission``); a plan made only of documentation-only steps needs each required check on at least one step, so it still runs the template's checks once."""
    for item in paths:
        parts = item.split("/")
        last = parts[-1].lower()
        if ".." in parts or not last.endswith(_DOC_SUFFIXES):
            return False
    return bool(paths)


def plan_admission(template_row: Mapping[str, Any], plan_nodes: Iterable[Mapping[str, Any]]) -> list[str]:
    """Does this planned work stay inside the template?  Returns the refusal sentences; an empty list means it does.

    Each node is a mapping with ``write_scope`` (the paths or patterns the step may change), ``checks`` (the checks it runs) and ``minimum_tier`` (the capability tier it needs), and optionally a
    ``node_id`` or ``title`` to name it.  A node that does not say what it needs is refused: only what is shown to be inside the template is admitted."""
    spec = spec_of(template_row) if template_row is not None else None
    try:
        tid = str(template_row["template_id"])
        kind, target_id = _row_target(template_row)
    except (KeyError, TypeError):
        return ["The stored plan template cannot be read safely, so the plan cannot be checked against it. Nothing was started. Ask a person with approve on the project to confirm a new template."]
    ask = f"ask a person with approve on {_where(kind, target_id)} to confirm a template that allows it"
    if spec is None:
        return [f"The stored plan template {tid} cannot be read safely, so the plan cannot be checked against it. Nothing was started. Ask a person with approve on {_where(kind, target_id)} to confirm a new template."]
    nodes = list(plan_nodes)
    out: list[str] = []
    if not nodes:
        return [f"The plan has no tasks to check against template {tid}, so it cannot be admitted. Nothing was started. Give the job work to do."]
    if len(nodes) > int(spec["max_tasks"]):
        out.append(f"This plan has {len(nodes)} tasks, but template {tid} allows at most {spec['max_tasks']} task{'' if int(spec['max_tasks']) == 1 else 's'}. Nothing was started. Ask for smaller work, or {ask}.")
    allowed, ceiling = list(spec["write_scope"]), str(spec["max_tier"])
    seen: set[str] = set()
    required_checks = [str(item) for item in spec["required_checks"]]
    code_steps = 0
    for position, node in enumerate(nodes, start=1):
        if not isinstance(node, Mapping):
            out.append(f"Task {position} of the plan cannot be read, so it cannot be checked against template {tid}. Nothing was started. Ask the planner for the plan again.")
            continue
        name = f"task {str(node.get('node_id') or node.get('title') or position)[:60]}"
        paths = node.get("write_scope")
        documentation = True        # unreadable paths are refused below; no second refusal for the checks
        if not isinstance(paths, (list, tuple)) or not paths or not all(isinstance(item, str) for item in paths):
            out.append(f"The {name} does not say which paths it may change, so it cannot be checked against template {tid}. Nothing was started. Ask the planner for the plan again.")
        else:
            documentation = _documentation_only(paths)
            outside = [item for item in paths if not _inside(item, allowed)]
            if outside:
                shown = ", ".join(repr(item[:80]) for item in outside[:3]) + (f" and {len(outside) - 3} more" if len(outside) > 3 else "")
                out.append(f"The {name} would change {shown}, which is outside what template {tid} allows ({', '.join(repr(item) for item in allowed[:3])}{' ...' if len(allowed) > 3 else ''}). "
                           f"Nothing was started. Ask for work inside those paths, or {ask}.")
        checks = node.get("checks")
        if isinstance(checks, (list, tuple)):
            seen.update(str(item) for item in checks)
            if not documentation:
                code_steps += 1
                out.extend(f"The {name} can change files that are not documentation but does not run the check `{required[:120]}` that template {tid} requires of every such step. Nothing was started. "
                           f"Ask for the plan with that check on that step, or {ask} without it." for required in required_checks if required not in {str(item) for item in checks})
        else:
            out.append(f"The {name} does not list its checks, so it cannot be checked against template {tid}. Nothing was started. Ask the planner for the plan again.")
        tier = node.get("minimum_tier")
        if not is_known_tier(tier):
            out.append(f"The {name} does not say which capability tier it needs, so it cannot be checked against template {tid}. Nothing was started. Ask the planner for the plan again.")
        elif TIER_ORDER[normalize_tier(tier)] > TIER_ORDER[ceiling]:
            out.append(f"The {name} needs the {normalize_tier(tier)} tier, but template {tid} allows at most {ceiling}. Nothing was started. Ask for simpler work, or {ask}.")
    for required in required_checks if code_steps == 0 else []:
        if required not in seen:
            out.append(f"Template {tid} requires every plan to run the check `{str(required)[:120]}`, and this plan does not. Nothing was started. Ask for the plan to include that check, or {ask} without it.")
    return out


class _Snapshot:
    """The database as one open transaction sees it (FC-21.2): every ``query`` that is not given a connection of its own uses this one, so the account, token and level lookups that
    ``judge`` makes all read the same snapshot as the rest of the judgement.  Anything else (``audit``, ``transaction``) is the database's own."""

    def __init__(self, database: Any, connection: Any) -> None:
        self._database, self._connection = database, connection

    def query(self, sql: str, parameters: tuple[Any, ...] = (), *, connection: Any | None = None) -> list[Any]:
        return self._database.query(sql, parameters, connection=connection if connection is not None else self._connection)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._database, name)


# ====================================================================================================== the store
class PlanTemplates:
    """Read and change plan templates.  Reads are fresh each time (nothing is cached); a change is one transaction with its audit row.

    ``clock`` is injectable for tests.  Nothing here starts work, and nothing here reads a request file: ownership of a project is read only from the recorded owner (a confirmation records it), so
    ``judge`` writes nothing inside the transaction of the caller."""

    def __init__(self, database: Any, *, clock: Callable[[], datetime] | None = None) -> None:
        self.db = database
        self._clock = clock or (lambda: datetime.now(UTC))

    def _now(self) -> datetime:
        return self._clock().astimezone(UTC)

    def _reader(self, connection: Any | None) -> Any:
        """The database for lookups made inside the caller's transaction (``connection``), or the database itself."""
        return self.db if connection is None else _Snapshot(self.db, connection)

    # ---- reading
    def _rows(self, template_id: str, connection: Any | None = None) -> list[Any]:
        return self.db.query("SELECT *, (SELECT MAX(version) FROM plan_templates m WHERE m.template_id=plan_templates.template_id) latest_version "
                             "FROM plan_templates WHERE template_id=? ORDER BY version", (template_id,), connection=connection)

    def latest(self, template_id: str, connection: Any | None = None) -> dict[str, Any] | None:
        """The newest version of a template as a dict (with ``latest_version``), or ``None``."""
        rows = self._rows(template_id, connection) if TEMPLATE_ID.fullmatch(str(template_id)) else []
        return dict(rows[-1]) if rows else None

    def version(self, template_id: str, version: int, connection: Any | None = None) -> dict[str, Any] | None:
        for row in (self._rows(template_id, connection) if TEMPLATE_ID.fullmatch(str(template_id)) else []):
            if int(row["version"]) == version:
                return dict(row)
        return None

    def revocations(self, template_id: str, connection: Any | None = None) -> list[dict[str, Any]]:
        return [dict(row) for row in self.db.query("SELECT template_id,version,event_type,occurred_at,actor,reason,intent_id FROM plan_template_events WHERE template_id=? ORDER BY version",
                                                   (template_id,), connection=connection)]

    def members_of(self, kind: str, target_id: str, connection: Any | None = None) -> list[str]:
        """The repositories a target holds now: a registered repository is itself, a group is its current members; a target that is gone or unreadable holds none (so a check against it refuses)."""
        try:
            if kind == "repository":
                return [target_id] if self.db.query("SELECT 1 FROM repositories WHERE repository_id=?", (target_id,), connection=connection) else []
            return sorted(Groups(self.db).get(target_id, connection)["members"])
        except ConductorError:
            return []
        except Exception:      # noqa: BLE001 - unreadable state is a refusal, never a pass
            return []

    def principal_kind(self, principal_id: str, connection: Any | None = None) -> str | None:
        rows = self.db.query("SELECT principal_kind FROM operator_principals WHERE principal_id=?", (principal_id,), connection=connection)
        return str(rows[0][0]) if rows else None

    def has_active_job_token(self, principal_id: str, connection: Any | None = None) -> bool:
        """Does this automation principal hold an active token (not revoked, not expired) with ``job:submit``, on a device that is not restricted to reading and not of a disabled account?"""
        try:
            if self.principal_kind(principal_id, connection) != "automation":
                return False
            account = acc.account_of_principal(self._reader(connection), principal_id)
            if account is not None and account["state"] != "active":
                return False
            rows = self.db.query(
                """SELECT t.expires_at FROM operator_tokens t
                   WHERE t.principal_id=?
                     AND NOT EXISTS(SELECT 1 FROM operator_token_events e WHERE e.token_id=t.token_id AND e.event_type='REVOKED')
                     AND NOT EXISTS(SELECT 1 FROM device_restrictions r WHERE r.principal_id=t.principal_id)
                     AND (EXISTS(SELECT 1 FROM json_each(t.scopes_json) WHERE value=?)
                          OR EXISTS(SELECT 1 FROM operator_token_scope_grants g WHERE g.token_id=t.token_id AND g.scope=?))""",
                (principal_id, JOB_SUBMIT, JOB_SUBMIT), connection=connection)
            now = self._now()
            return any((expires := _parse_time(row["expires_at"])) is not None and expires > now for row in rows)
        except Exception:      # noqa: BLE001 - unreadable state is a refusal, never a pass
            return False

    def confirmer_in_force(self, row: Mapping[str, Any], members: Sequence[str], connection: Any | None = None) -> bool:
        """Does the person who confirmed this version still hold approve on every repository it covered (and is their account active)?

        The workstation operator (a local principal) always does.  A device that belonged to no account counts only while no account exists (D-032); once accounts exist it fails closed."""
        try:
            reader = self._reader(connection)      # (FC-21.2: every read of one judgement comes from one snapshot)
            confirmer, account_id = str(row["confirmed_by"]), row["confirmed_by_account"]
            if confirmer.startswith("local:"):
                return True
            if account_id is None:
                return not acc.accounts_exist(reader)
            if reader.query("SELECT 1 FROM account_removals WHERE account_id=?", (str(account_id),)):
                return False
            viewer = request_authority.Viewer.for_account(reader, str(account_id))
            if viewer.account is None or viewer.blocked:
                return False
            return bool(members) and not viewer.lacking(request_authority.GroupProject(tuple(members)), request_authority.APPROVE)
        except Exception:      # noqa: BLE001 - unreadable state is a refusal, never a pass
            return False

    def standing(self, row: Mapping[str, Any], connection: Any | None = None) -> str:
        """One word for where a version stands, from the same facts ``judge`` uses (``REVOKED``, ``SUPERSEDED``, ``EXPIRED``, ``CONFIRMER_LOST``, ``MEMBERS_CHANGED``, ``IN_FORCE``)."""
        try:
            tid, version = str(row["template_id"]), int(row["version"])
            if any(int(event["version"]) == version for event in self.revocations(tid, connection)):
                return "REVOKED"
            if int(row["latest_version"]) > version:
                return "SUPERSEDED"
            expires = _parse_time(row["expires_at"])
            if expires is None or expires <= self._now():
                return "EXPIRED"
            members = sorted(json.loads(str(row["member_ids_json"])))
            if not self.confirmer_in_force(row, members, connection):
                return "CONFIRMER_LOST"
            if self.members_of(*_row_target(row), connection) != members:
                return "MEMBERS_CHANGED"
            return "IN_FORCE"
        except Exception:      # noqa: BLE001 - unreadable state is not in force
            return "UNREADABLE"

    def has_template_in_force(self, principal_id: str, connection: Any | None = None) -> bool:
        """Does this automation principal have at least one plan template in force right now (not revoked, superseded or expired, its confirmer still holding approve, its target as confirmed)?
        Used before a principal may upload a document for a job (FC-21.2); bounded, and anything unreadable is no."""
        try:
            ids = [str(row[0]) for row in self.db.query("SELECT DISTINCT template_id FROM plan_templates WHERE principal_id=? ORDER BY template_id LIMIT 50", (principal_id,), connection=connection)]
            for template_id in ids:
                row = self.latest(template_id, connection)
                if row is not None and str(row["principal_id"]) == principal_id and self.standing(row, connection) == "IN_FORCE":
                    return True
        except Exception:      # noqa: BLE001 - unreadable state is a no, never a yes
            return False
        return False

    def describe(self, row: Mapping[str, Any], connection: Any | None = None) -> dict[str, Any]:
        """A template version as a plain view (no secret exists in a row): its bounds, who confirmed it and where it stands now."""
        spec = spec_of(row) or {}
        kind, target_id = _row_target(row)
        return {"template_id": row["template_id"], "version": int(row["version"]), "principal_id": row["principal_id"], "target_kind": kind, "target_id": target_id,
                "members": json.loads(str(row["member_ids_json"])), "risk_ceiling": spec.get("risk_ceiling"), "write_scope": spec.get("write_scope"), "required_checks": spec.get("required_checks"),
                "max_tier": spec.get("max_tier"), "max_tasks": spec.get("max_tasks"), "expires_at": row["expires_at"], "description": spec.get("description"),
                "confirmed_at": row["confirmed_at"], "confirmed_by": row["confirmed_by"], "spec_sha256": row["spec_sha256"], "standing": self.standing(row, connection),
                "principal_has_token": self.has_active_job_token(str(row["principal_id"]), connection)}

    def list(self, viewer: Any | None = None) -> list[dict[str, Any]]:
        """The newest version of every template.  With a ``viewer`` only the templates it may read on every repository they cover; without one (the workstation) all of them."""
        out = []
        for row in self.db.query("SELECT *, (SELECT MAX(version) FROM plan_templates m WHERE m.template_id=plan_templates.template_id) latest_version FROM plan_templates "
                                 "WHERE version=(SELECT MAX(version) FROM plan_templates m WHERE m.template_id=plan_templates.template_id) ORDER BY confirmed_at, template_id"):
            if viewer is not None:
                members = json.loads(str(row["member_ids_json"]))
                if not (viewer.sees_all or (not viewer.blocked and viewer.level(request_authority.GroupProject(tuple(members)), None) >= request_authority.READ)):
                    continue
            out.append(self.describe(dict(row)))
        return out

    def show(self, template_id: str, viewer: Any | None = None) -> dict[str, Any]:
        """The newest version of one template and its earlier versions' numbers and digests; a template the viewer may not read reads as unknown."""
        row = self.latest(template_id)
        if row is not None and viewer is not None:
            members = json.loads(str(row["member_ids_json"]))
            if not (viewer.sees_all or (not viewer.blocked and viewer.level(request_authority.GroupProject(tuple(members)), None) >= request_authority.READ)):
                row = None
        if row is None:
            raise PlanTemplateError(f"There is no plan template {_shown(template_id)}, or it is not shared with you. See the templates with: {EXAMPLE_COMMAND}")
        events = self.revocations(str(row["template_id"]))
        return {**self.describe(row), "history": [{"version": int(item["version"]), "confirmed_at": item["confirmed_at"], "spec_sha256": item["spec_sha256"]} for item in self._rows(str(row["template_id"]))],
                "revocations": [{key: item[key] for key in ("version", "occurred_at", "actor", "reason")} for item in events]}

    # ---- what a confirmation is bound to
    def check_state(self, spec: Mapping[str, Any], connection: Any | None = None) -> tuple[str | None, list[str]]:
        """``(the principal's kind or None, the members of the target now)`` for an already validated specification."""
        kind, target_id = target_of(spec)
        return self.principal_kind(str(spec["principal_id"]), connection), self.members_of(kind, target_id, connection)

    def facts(self, target: str, spec: Mapping[str, Any]) -> dict[str, Any]:
        """The state a ``plan_template.set`` was judged against; its digest is the precondition.  Holds the specification's digest, the principal's kind, the previous version and the target's members."""
        kind, target_id = target_of(spec)
        principal_kind, members = self.check_state(spec)
        previous = self.latest(target) if target != NEW else None
        return {"template": target, "spec_sha256": spec_digest(spec), "principal_kind": principal_kind, "target_kind": kind, "target_id": target_id, "members": members,
                "previous_version": 0 if previous is None else int(previous["version"]), "previous_spec_sha256": None if previous is None else str(previous["spec_sha256"]),
                "previous_revoked": False if previous is None else any(int(item["version"]) == int(previous["version"]) for item in self.revocations(target))}

    def revoke_facts(self, target: str) -> dict[str, Any]:
        row = self.latest(target)
        return {"template": target, "latest_version": 0 if row is None else int(row["version"]), "spec_sha256": None if row is None else str(row["spec_sha256"]),
                "revoked": False if row is None else any(int(item["version"]) == int(row["version"]) for item in self.revocations(target))}

    def refusal_for_state(self, target: str, spec: Mapping[str, Any], connection: Any | None = None) -> str | None:
        """The plain reason a specification cannot be confirmed against the state as it is now, or ``None``: the principal must be a known automation principal, the target must exist (and a group
        must have members), and a template that was revoked is replaced by a new one, not changed."""
        from .group_planning import MAX_GROUP_MEMBERS
        principal_id = str(spec["principal_id"])
        kind, members = self.check_state(spec, connection)
        if kind is None:
            return (f"There is no principal called {principal_id!r}, so no template can be made for it. Nothing was saved. "
                    "Issue it a token first (forgecommand token issue, with --kind automation and --scope job:submit), then confirm the template.")
        if kind != "automation":
            return (f"{principal_id!r} is a person's principal, not an automation principal. A template lets an automation principal submit work without a person confirming each plan, so it is for an "
                    "automation principal only. Nothing was saved. Choose an automation principal.")
        tkind, target_id = target_of(spec)
        if not members:
            return (f"The {'repository' if tkind == 'repository' else 'group'} {target_id!r} is not registered" + ("" if tkind == "repository" else ", or it has no repositories")
                    + ". Nothing was saved. See what is registered with: forgecommand repo list" + ("" if tkind == "repository" else " and forgecommand groups list"))
        if tkind == "group" and len(members) > MAX_GROUP_MEMBERS:
            return f"The group {target_id!r} has {len(members)} repositories, and one piece of work can span at most {MAX_GROUP_MEMBERS}. Nothing was saved. Use a smaller group."
        if target != NEW:
            previous = self.latest(target, connection)
            if previous is None:
                return f"There is no plan template {_shown(target)}. Nothing was saved. See the templates with: {EXAMPLE_COMMAND}"
            if any(int(item["version"]) == int(previous["version"]) for item in self.revocations(target, connection)):
                return f"Template {target} was revoked, so it cannot be changed. Nothing was saved. Confirm a new template instead."
        return None

    # ---- changing
    def set(self, target: str, spec: Mapping[str, Any], *, principal_id: str, account_id: str | None, intent_id: str | None) -> dict[str, Any]:
        """Record a confirmed version.  ``target`` is ``new`` (a new ``pt-`` id, version 1) or the template's id (the next version).  Called by the intent after the person and their level on every
        repository were judged; this re-checks the state under the write lock and refuses anything that is not as the confirmation described."""
        spec = dict(spec)
        digest = spec_digest(spec)
        kind, target_id = target_of(spec)
        with self.db.transaction() as connection:
            message = self.refusal_for_state(target, spec, connection)
            if message is not None:
                raise PlanTemplateError(message)
            members = self.members_of(kind, target_id, connection)
            previous = self.latest(target, connection) if target != NEW else None
            template_id = target if previous is not None else "pt-" + secrets.token_hex(8)
            version = 1 if previous is None else int(previous["version"]) + 1
            now = _iso(self._now())
            connection.execute(
                "INSERT INTO plan_templates(template_id,version,principal_id,target_kind,target_id,member_ids_json,spec_json,spec_sha256,expires_at,confirmed_at,confirmed_by,confirmed_by_account,intent_id) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (template_id, version, str(spec["principal_id"]), kind, target_id, json.dumps(members), canonical_json(spec), digest, str(spec["expires_at"]), now, principal_id, account_id,
                 intent_id or "none"))
            self.db.audit(
                connection, actor=principal_id, event_type="PLAN_TEMPLATE_CONFIRMED", reason=f"plan template {template_id} version {version} confirmed", controller_version=__version__, policy_version=POLICY,
                details={"template_id": template_id, "version": version, "principal_id": str(spec["principal_id"]), "target_kind": kind, "target_id": target_id, "members": members, "spec_sha256": digest,
                         "risk_ceiling": spec["risk_ceiling"], "expires_at": spec["expires_at"], "previous_version": None if previous is None else int(previous["version"])})
        return {"template_id": template_id, "version": version, "spec_sha256": digest, "principal_id": str(spec["principal_id"]), "target_kind": kind, "target_id": target_id, "members": members,
                "expires_at": str(spec["expires_at"]), "previous_version": None if previous is None else int(previous["version"])}

    def revoke(self, template_id: str, reason: str, *, actor: str, intent_id: str | None) -> dict[str, Any]:
        """Revoke the newest version of a template, effective at once.  Revoking twice changes and audits nothing and says so."""
        reason = clean_reason(reason)
        with self.db.transaction() as connection:
            row = self.latest(template_id, connection)
            if row is None:
                raise PlanTemplateError(f"There is no plan template {_shown(template_id)}, so nothing was revoked. See the templates with: {EXAMPLE_COMMAND}")
            version = int(row["version"])
            if connection.execute("SELECT 1 FROM plan_template_events WHERE template_id=? AND version=? AND event_type='REVOKED'", (template_id, version)).fetchone() is not None:
                return {"template_id": template_id, "version": version, "revoked": True, "already_revoked": True,
                        "message": f"Template {template_id} (version {version}) was already revoked, so nothing changed."}
            connection.execute("INSERT INTO plan_template_events(template_id,version,event_type,occurred_at,actor,reason,intent_id) VALUES(?,?,?,?,?,?,?)",
                               (template_id, version, "REVOKED", _iso(self._now()), actor, reason, intent_id or "none"))
            self.db.audit(connection, actor=actor, event_type="PLAN_TEMPLATE_REVOKED", reason=reason, controller_version=__version__, policy_version=POLICY,
                          details={"template_id": template_id, "version": version, "spec_sha256": str(row["spec_sha256"]), "principal_id": str(row["principal_id"])})
        return {"template_id": template_id, "version": version, "revoked": True, "already_revoked": False,
                "message": f"Template {template_id} (version {version}) was revoked. {row['principal_id']} can no longer submit work under it."}

    # ---- what a person is shown before confirming
    @staticmethod
    def _bounds_lines(spec: Mapping[str, Any], members: Sequence[str]) -> list[str]:
        kind, target_id = target_of(spec)
        where = target_id if kind == "repository" else f"the group {target_id} ({', '.join(members[:5])}{' ...' if len(members) > 5 else ''})"
        checks = list(spec["required_checks"])
        return [f"{spec['principal_id']} may then submit work without a person confirming each plan, but only:",
                f"  where: {where}", f"  up to this risk: {spec['risk_ceiling']}",
                f"  changing only: {', '.join(spec['write_scope'][:6])}{' ...' if len(spec['write_scope']) > 6 else ''}",
                "  running these checks: " + ((", ".join(f"`{item}`" for item in checks[:4]) + (" ..." if len(checks) > 4 else "")) if checks else "none required"),
                f"  using at most the {spec['max_tier']} capability tier, with at most {spec['max_tasks']} task{'' if spec['max_tasks'] == 1 else 's'}", f"  until: {time_words.words(spec['expires_at'], exact=True)}", f"Description: {spec['description']}"]

    @staticmethod
    def describe_change(before: Mapping[str, Any] | None, after: Mapping[str, Any]) -> list[str]:
        """What changed from the previous confirmed version, one line for each field that differs (the whole thing is new when there is no previous version)."""
        if before is None:
            return ["This is a new template (version 1)."]
        lines = []
        for name in SPEC_FIELDS:
            if before.get(name) != after.get(name):
                lines.append(f"{name.replace('_', ' ').capitalize()}: {_brief(before.get(name))} -> {_brief(after.get(name))}")
        return lines or ["Nothing differs from the previous version, but a new version needs a new confirmation."]

    def preview_set(self, target: str, spec: Mapping[str, Any]) -> dict[str, Any]:
        """The words for a person to read before confirming ``plan_template.set``: what the principal may then submit, where, up to what risk, and what changed from the previous version."""
        previous = self.latest(target) if target != NEW else None
        before = None if previous is None else spec_of(previous)
        kind, target_id = target_of(spec)
        members = self.members_of(kind, target_id)
        warnings = ["Confirming this is the one time a person decides: after it, the automation principal's jobs inside these bounds start without anyone confirming their plans. "
                    "Nothing outside these bounds is admitted, and revoking the template stops it at once."]
        if "**" in spec["write_scope"]:
            warnings.append("The path pattern ** lets the work change anything in the repository.")
        if not spec["required_checks"]:
            warnings.append("No check is required, so a plan inside these bounds could change files without running any check of the template's.")
        if spec["risk_ceiling"] in ("HIGH", "CRITICAL"):
            warnings.append(f"The risk ceiling is {spec['risk_ceiling']}: the automation principal may submit plans as risky as that. A plan that risky starts no task until a person lets it.")
        if not self.has_active_job_token(str(spec["principal_id"])):
            warnings.append(f"{spec['principal_id']} has no active access token with the {JOB_SUBMIT} scope yet, so it cannot submit anything until an administrator issues one.")
        return {"title": ("Confirm a plan template" if previous is None else f"Confirm version {int(previous['version']) + 1} of plan template {target}") + f" for {spec['principal_id']}",
                "changes": [*self._bounds_lines(spec, members), "", *self.describe_change(before, spec)], "warnings": warnings, "blocked": self.refusal_for_state(target, spec),
                "ends_your_session": False, "confirm_label": "Confirm the template"}

    def preview_revoke(self, target: str, reason: str | None) -> dict[str, Any]:
        row = self.latest(target)
        if row is None:
            return {"title": "Revoke a plan template", "changes": [], "warnings": [], "blocked": f"There is no plan template {_shown(target)}. See the templates with: {EXAMPLE_COMMAND}",
                    "ends_your_session": False, "confirm_label": "Revoke the template"}
        revoked = any(int(item["version"]) == int(row["version"]) for item in self.revocations(target))
        kind, target_id = _row_target(row)
        return {"title": f"Revoke plan template {target}", "ends_your_session": False, "confirm_label": "Revoke the template", "warnings": [],
                "changes": [f"Version {int(row['version'])} of template {target} stops being usable at once.", f"{row['principal_id']} can no longer submit work under it in {_on(kind, target_id)}.",
                            "The template stays in the ledger, and a person can confirm a new one."] + ([f"Reason: {reason}"] if reason else []),
                "blocked": "Nothing would change." if revoked else None}

    # ---- the admission the job intent will make
    def judge(self, connection: Any, template_id: str, *, principal_id: str, target: Mapping[str, str], risk: str, version: int | None = None) -> list[str]:
        """Read the current state inside the caller's transaction (``connection``) and return ``admission``'s refusal sentences.  Nothing is cached, so a revocation, an expiry, a changed group, a
        confirmer who lost approve or the loss of the principal's last ``job:submit`` token is refused on the very next call.  ``version`` pins the version a caller holds (a lower one is superseded)."""
        try:
            row = self.latest(template_id, connection) if version is None else self.version(template_id, version, connection)
            if row is None:
                return admission(None, [], self._now(), principal_id=principal_id, target=target, risk=risk, confirmer_ok=False, current_members=None, active_job_token=False)
            if version is not None:
                row["latest_version"] = int((self.latest(template_id, connection) or row)["version"])
            members = sorted(json.loads(str(row["member_ids_json"])))
            current = self.members_of(*_row_target(row), connection)
            return admission(row, self.revocations(template_id, connection), self._now(), principal_id=principal_id, target=target, risk=risk,
                             confirmer_ok=self.confirmer_in_force(row, members, connection), current_members=current, active_job_token=self.has_active_job_token(principal_id, connection))
        except Exception:      # noqa: BLE001 - unknown or unreadable state is a refusal, never a pass
            return ["The plan template or the state it depends on could not be read, so nothing can be admitted. Nothing was started. Try again; if it keeps failing, check the controller with: forgecommand doctor"]
