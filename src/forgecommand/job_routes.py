"""The controller's job lists, as entries ready to be walked (Stage 17b.1, D-027, D-028, D-038).

``jobs.assignments`` (an operator's ordered lists) and ``models.connections`` (an administrator's connections) are read from the controller's stored settings **at every call**, so a
change applies to the next call and nothing is cached.  This module turns one job's list into ``RouteEntry`` objects for ``agent_routing`` to walk, and supplies the checks that
decide, immediately before each entry, whether it may be used:

* its own readiness: a local model must hold a current, exact Fleet qualification for the job's role; an agent command-line tool must hold an unexpired qualification for the job
  that matches its exact identity (kind, model, effort and the version the tool reports now);
* the cloud boundary, read fresh from durable state before **each** cloud entry (``CloudAccess.decision``): cloud connections on, the air-gapped lock off, and the project
  granted; a decision that changes between two entries is honoured by the second;
* the project's operating-policy allowlists (FR-18), checked before any call.

Everything here fails closed: an unreadable setting, an unknown connection, an unreadable identity or a missing qualification means the entry is skipped, with the reason in words.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Callable, Mapping, Sequence

from . import agent_routing as routing
from . import agent_tools
from . import connections as connections_module
from . import hosted_api
from . import job_qualification as jq
from .adapter_builtins import HOSTED_APIS, HOSTED_KIND, TOOL_KINDS
from .agent_routing import AdviceRouter, AnswerRouter, EntryCheck, PlannerRouter, Refusal, ReviewRouter, RouteEntry
from .cloud_access import CloudAccess
from .key_store import KeyStore
from .connections import JOB_ROLES, JOB_WORDS, JOBS, LOCAL_MODEL
from .capability_registry import NO_LOCAL_READER_WORDS  # noqa: F401  (re-exported: the one sentence for "no local picture reader")
from .qualification_suite import VISION_ROLE
from .errors import ConfigurationError
from .machines import LOCAL_MACHINE_ID
from .settings_store import SettingsRecord, SettingsStore
from .structured_agents import LocalReviewAdapter, LocalStructuredAdapter, StructuredAgentUnavailable

Pictures = Callable[[str, int], bytes]
MAX_ATTACHED_PICTURES = 4      # a reader that does not state a limit (an allowlisted local tool kind) takes the platform maximum
UNREADABLE_READER_WORDS = "Whether a local model can read pictures could not be read just now, so it is treated as no."


def _status_only_pictures(_digest: str, _size: int) -> bytes:
    """Stands in for the picture source when a route list is only inspected: it makes a qualified, flagged endpoint report that it reads pictures, and is never called."""
    raise StructuredAgentUnavailable("this view of the routes does not read pictures")


@dataclass(frozen=True)
class LocalPictureReaders:
    """Which local routes read pictures right now: the endpoint (or connection) ids, and the plain reason when there are none."""

    ids: tuple[str, ...]
    reason: str | None
    max_pictures: int = 0      # the most pictures any one of these routes takes in a request (the largest, when there are several)

    @property
    def available(self) -> bool:
        return bool(self.ids)

    def takes(self, pictures: int | None) -> bool:
        """Whether these routes can read a request with ``pictures`` eligible pictures: at least one reader, and every picture fits the largest ``max_pictures`` (``None``: the count is not known)."""
        return self.available and (pictures is None or pictures <= self.max_pictures)


FLEET_FIX = "forgecommand qualification requalify-fleet"


def endpoint_role_fix(endpoint_id: str | None = None, role: str | None = None, held: Sequence[str] = ()) -> str:
    """The one command line that gives a model endpoint a role: ``--role`` is the complete set, so the roles it already holds are repeated, then the Fleet is requalified."""
    roles = list(dict.fromkeys([role or "<role>", *held]))
    flags = " ".join(f"--role {item}" for item in roles)
    return f"run `forgecommand setup endpoint roles {endpoint_id or '<endpoint>'} {flags}` (--role is the complete set), then `{FLEET_FIX}`"


def held_roles(settings: Any, endpoint_id: Any) -> tuple[str, ...]:
    """The roles a model endpoint already holds, for the wording of :func:`endpoint_role_fix` (none when it cannot be read)."""
    try:
        return tuple(settings.endpoint(str(endpoint_id)).model_roles)
    except Exception:  # noqa: BLE001 - only for the wording
        return ()


def checked_opener(settings: Any) -> dict[str, Any]:
    """With a declared inference network policy the local adapters connect to a checked address (D-021); otherwise a direct opener with no proxy and no redirect (P9-03)."""
    policy = getattr(settings, "inference_network_policy", None)
    if policy is None:
        from .inference_policy import direct_opener
        return {"opener": direct_opener().open}
    from .inference_policy import checked_urlopen
    return {"opener": checked_urlopen(policy)}


def _local_status(controller: Any, endpoint: Any, job: str, now: datetime, qualifier: Callable[..., Any] | None) -> jq.QualificationStatus:
    """The Fleet's verdict for one local model and one job role, as a status.  Reads durable state now; never raises."""
    return _role_status(controller, endpoint, JOB_ROLES[job], JOB_WORDS[job].lower(), now, qualifier)


def _role_status(controller: Any, endpoint: Any, role: str, what: str, now: datetime, qualifier: Callable[..., Any] | None) -> jq.QualificationStatus:
    """The Fleet's verdict for one local model and one Fleet role (``what`` is how the status words name the job).  Reads durable state now; never raises."""
    from .build_identity import controller_build
    from .qualification_gate import (
        CAPABILITY_ENDPOINT_UNCONFIGURED, CONFIGURED_ENDPOINT_NOT_IN_FLEET, DEFAULT_MIN_KIND, NO_ACTIVE_FLEET_EPOCH, NO_FRESH_EXACT_QUALIFICATION,
        QUALIFICATION_CONTROLLER_BUILD_MISMATCH, RUNTIME_IDENTITY_MISMATCH, dispatch_capability_id, explain, qualified_capability, record_from_connection,
    )
    judge = qualifier or qualified_capability
    if role not in getattr(endpoint, "model_roles", ()):
        return jq.QualificationStatus(jq.NOT_QUALIFIED, f"its model endpoint does not declare the {role!r} role ("
                                                        f"{endpoint_role_fix(getattr(endpoint, 'endpoint_id', None), role, tuple(getattr(endpoint, 'model_roles', ())))})")
    try:
        with controller.db.transaction(immediate=False) as connection:
            verdict = judge(connection, controller.settings, endpoint_id=endpoint.endpoint_id, capability_id=dispatch_capability_id(controller.settings, endpoint.endpoint_id),
                            role=role, now=now, min_kind=DEFAULT_MIN_KIND, controller_build=controller_build())
            expires = None
            if verdict.qualified and verdict.qualification_id and verdict.qualification_digest:
                try:
                    record = record_from_connection(connection, verdict.qualification_id, verdict.qualification_digest)
                    expires = None if record is None else str(record.envelope.payload.get("expires_at"))
                except Exception:  # noqa: BLE001 - the expiry is only for display
                    expires = None
    except Exception as exc:  # noqa: BLE001 - fail closed
        return jq.QualificationStatus(jq.UNREADABLE, f"its Fleet qualification could not be read ({type(exc).__name__}), so it cannot be shown to be qualified for the {what} job")
    if verdict.qualified:
        days = None
        if expires:
            try:
                days = max(0, int((datetime.fromisoformat(expires) - now).total_seconds() // 86400))
            except ValueError:
                days = None
        return jq.QualificationStatus(jq.QUALIFIED, f"qualified for the {what} job (Fleet role {role!r})", expires, None, days)
    code = verdict.reason_code
    if code in {RUNTIME_IDENTITY_MISMATCH, QUALIFICATION_CONTROLLER_BUILD_MISMATCH}:
        state = jq.STALE
    else:
        state = jq.NOT_QUALIFIED
    if code == NO_ACTIVE_FLEET_EPOCH or code in {CONFIGURED_ENDPOINT_NOT_IN_FLEET, CAPABILITY_ENDPOINT_UNCONFIGURED, NO_FRESH_EXACT_QUALIFICATION}:
        hint = f"To add the {role!r} role, {endpoint_role_fix(getattr(endpoint, 'endpoint_id', None), role, tuple(getattr(endpoint, 'model_roles', ())))}"
    else:
        hint = f"Requalify the Fleet: {FLEET_FIX}"
    return jq.QualificationStatus(state, f"it has no valid qualification for the {role!r} role ({explain(code)}). {hint}")


def connection_jobs(overview: Mapping[str, Any]) -> dict[str, dict[str, list[Any]]]:
    """How each listed connection serves its jobs, worked out from ``JobRoutes.overview`` (issue row 91): ``in_use`` (job titles it is used for now), ``fallback`` (jobs where it is
    further down the list, grouped by the label of the list's first entry) and ``first_not_usable`` (jobs where it heads the list but cannot be used).  The entry in use is the one
    ``jobs show`` and the Status page name: the first usable one."""
    found: dict[str, dict[str, list[Any]]] = {}
    for job in overview.get("jobs") or []:
        entries = job.get("entries") or []
        chosen = next((entry["connection_id"] for entry in entries if entry.get("usable")), None)
        for position, entry in enumerate(entries):
            use = found.setdefault(entry["connection_id"], {"in_use": [], "fallback": [], "first_not_usable": []})
            if entry["connection_id"] == chosen:
                use["in_use"].append(job["title"])
            elif position == 0:
                use["first_not_usable"].append(job["title"])
            else:
                after = entries[0]["label"]
                group = next((item for item in use["fallback"] if item["after"] == after), None)
                if group is None:
                    group = {"after": after, "jobs": []}
                    use["fallback"].append(group)
                group["jobs"].append(job["title"])
    return found


class JobRoutes:
    """Build, check and describe the job lists. ``qualifier`` replaces the Fleet judgement, ``versions`` the tool version reader and ``tool_seams`` the process launcher (tests)."""

    def __init__(self, controller_provider: Callable[[], Any], *, clock: Callable[[], datetime] | None = None, qualifier: Callable[..., Any] | None = None,
                 versions: agent_tools.VersionReader | None = None, tool_seams: Mapping[str, Any] | None = None, key_seams: Mapping[str, Any] | None = None,
                 hosted_seams: Mapping[str, Any] | None = None) -> None:
        self._controller_provider = controller_provider
        self._clock = clock or (lambda: datetime.now(UTC))
        self._qualifier = qualifier
        self.versions = versions or agent_tools.VersionReader(**{key: value for key, value in dict(tool_seams or {}).items() if key in {"runner", "which"}})
        self.tool_seams = dict(tool_seams or {})
        self.key_seams = dict(key_seams or {})         # tests: {"environ": ..., "state_dir": ..., "bao": ...} for the key store
        self.hosted_seams = dict(hosted_seams or {})   # tests: {"context": ssl context, "sender": ...} for the hosted API transport

    def _cloud_why_not(self) -> str | None:
        """Asked before every hosted request: None when cloud is on now, else the short reason (the settings are read again each time)."""
        state = self.record().state
        if state == "on":
            return None
        return {"locked": "the air-gapped lock is on", "unreadable": "the cloud settings could not be read", "off": "cloud connections are off"}.get(state, "the cloud settings could not be read")

    # ---- state read now
    @property
    def controller(self) -> Any:
        return self._controller_provider()

    def store(self) -> SettingsStore:
        return SettingsStore(self.controller.db, clock=self._clock)

    def record(self) -> SettingsRecord:
        return self.store().current()

    def cloud(self) -> CloudAccess:
        return CloudAccess(self.controller.db, clock=self._clock)

    def qualifications(self) -> jq.JobQualifications:
        return jq.JobQualifications(self.controller.db, clock=self._clock)

    def keys(self) -> KeyStore:
        """The stored keys, read now.  The key store setting (``keys.openbao``) is read from the stored settings at every use."""
        from pathlib import Path
        seams = dict(self.key_seams)
        state_dir = seams.pop("state_dir", None) or Path(self.controller.settings.database).parent
        return KeyStore(self.controller.db, clock=self._clock, state_dir=state_dir, openbao=lambda: self.record().values.get("keys.openbao") if self.record().readable else None, **seams)

    # ---- one connection, one job
    def tool_identity(self, connection: Mapping[str, Any]) -> dict[str, Any]:
        if connection.get("kind") == HOSTED_KIND:      # a hosted API has no program: its identity is where it is and which model, never the key (D-040)
            return hosted_api.HostedSpec.from_connection(connection).identity()
        spec = agent_tools.ToolSpec.from_connection(connection)
        return {"kind": spec.kind, "model": spec.model, "effort": spec.effort, "version": self.versions.read(spec)}

    def status(self, connection: Mapping[str, Any], job: str) -> jq.QualificationStatus:
        """Whether this connection is qualified for this job right now (never raises)."""
        now = self._clock().astimezone(UTC)
        if connection.get("kind") == LOCAL_MODEL:
            try:
                endpoint = self.controller.settings.endpoint(str(connection.get("endpoint_id")))
            except ConfigurationError:
                return jq.QualificationStatus(jq.NOT_QUALIFIED, f"its model endpoint {connection.get('endpoint_id')!r} is not configured on this controller (forgecommand fleet status)")
            return _local_status(self.controller, endpoint, job, now, self._qualifier)
        refusal = agent_tools.unsupported_reason(str(connection.get("kind")))
        if connection.get("kind") == HOSTED_KIND and connection.get("api") not in HOSTED_APIS:
            return jq.QualificationStatus(jq.NOT_QUALIFIED, "it names an API this controller does not speak")
        if refusal is not None:    # a kind that cannot be isolated to a read-only model call is never qualified or used
            return jq.QualificationStatus(jq.NOT_QUALIFIED, refusal)
        return self.qualifications().status(connection, job, lambda: self.tool_identity(connection))

    def reads_pictures(self, endpoint: Any, image_source: Pictures | None) -> bool:
        """FC-32.4: may pictures be sent to this local model?  Only when its endpoint is flagged ``accepts_images``, a picture source is given, and the Fleet holds a current, exact
        qualification of its ``vision`` role (the picture case).  Read from durable state now; anything unreadable is no."""
        if getattr(endpoint, "accepts_images", False) is not True or image_source is None:
            return False
        return _role_status(self.controller, endpoint, VISION_ROLE, "picture reading", self._clock().astimezone(UTC), self._qualifier).ok

    def local_picture_readers(self, local_kinds: Sequence[str] = ()) -> "LocalPictureReaders":
        """The ONE answer to "does a local route read pictures?" (FC-32.4), used by the hold on attachments, the intent check and the capability registry.

        A reader is a planner entry that is not a cloud route, whose adapter reads pictures, and that is usable right now (qualified for the planner job, which for a local model includes the
        picture case).  ``local_kinds`` are the allowlisted adapter kinds that take images and carry the allowlist's ``local`` flag: such a kind counts only when a connection of that kind is on
        the planner list as a usable non-cloud route, so a flag on a kind that is not a route no longer says anything (FC-32.3 gap).  Never raises: not knowing is "none"."""
        try:
            entries = self.entries("planner", image_source=_status_only_pictures)
            ready = self._ready("planner")
            found = []
            largest = 0
            for entry in entries:
                if entry.cloud or entry.adapter is None:
                    continue
                reads = getattr(entry.adapter, "accepts_images", False) is True or entry.kind in set(local_kinds)
                if reads and ready(entry) is None:
                    found.append(str(entry.connection.get("endpoint_id") or entry.connection_id))
                    largest = max(largest, int(getattr(entry.adapter, "max_pictures", 0) or MAX_ATTACHED_PICTURES))
            return LocalPictureReaders(tuple(dict.fromkeys(found)), None if found else NO_LOCAL_READER_WORDS, largest)
        except Exception:  # noqa: BLE001 - fail closed
            return LocalPictureReaders((), UNREADABLE_READER_WORDS)

    # ---- the entries of one list
    def _adapter(self, job: str, connection: Mapping[str, Any], image_source: Pictures | None) -> tuple[Any, str, dict[str, str | None]]:
        """``(adapter, identity text, allowlist dimensions)`` for one connection and job."""
        if connection["kind"] == LOCAL_MODEL:
            controller = self.controller
            endpoint = controller.settings.endpoint(str(connection["endpoint_id"]))
            options = checked_opener(controller.settings)
            if job in {"planner", "reviewer"} and self.reads_pictures(endpoint, image_source):
                options = {**options, "image_source": image_source, "max_pictures": endpoint.max_pictures}      # FC-32.4: flagged, picture case passed, and a picture source given
            if job == "planner":
                adapter: Any = LocalStructuredAdapter(base_url=endpoint.url, model=endpoint.served_model_id, model_identity=endpoint.model_identity, **options)
            elif job == "reviewer":
                adapter = LocalReviewAdapter(base_url=endpoint.url, model=endpoint.served_model_id, model_identity=endpoint.model_identity, **options)
            elif job == "approval_recommender":
                adapter = agent_tools.LocalAdviceAdapter(base_url=endpoint.url, model=endpoint.served_model_id, model_identity=endpoint.model_identity, **options)
            else:
                adapter = endpoint                       # the answerer talks to the endpoint through the answering model's own cancellable call
            return adapter, endpoint.model_identity, {"provider": endpoint.provider, "model": endpoint.model_identity, "runtime": None, "machine": LOCAL_MACHINE_ID}
        if connection["kind"] == HOSTED_KIND:
            spec = hosted_api.HostedSpec.from_connection(connection)
            return (hosted_api.adapter_for(job, spec, self.keys(), **{**self.hosted_seams, "cloud_check": self._cloud_why_not}), spec.model,
                    {"provider": spec.provider, "model": spec.model, "runtime": "hosted-api-v1", "machine": spec.machine})   # (a hosted API is never this machine; see HostedSpec.provider)
        spec = agent_tools.ToolSpec.from_connection(connection)
        seams = dict(self.tool_seams)
        if job in {"planner", "reviewer"} and image_source is not None:
            seams["image_source"] = image_source
        kind = TOOL_KINDS[spec.kind]
        return (agent_tools.adapter_for(job, spec, **seams), spec.model,
                {"provider": kind.provider, "model": spec.model, "runtime": agent_tools.runtime_name(spec.kind), "machine": LOCAL_MACHINE_ID})

    def entries(self, job: str, *, image_source: Pictures | None = None) -> list[RouteEntry]:
        """The entries of one job's list, read from the stored settings now.  An unreadable setting raises ``StructuredAgentUnavailable`` (no model is used)."""
        record = self.record()
        if not record.readable:
            raise StructuredAgentUnavailable("The stored settings could not be read safely, so no model connection is used until they can be (forgecommand settings show).")
        known = connections_module.by_id(record.connections)
        out: list[RouteEntry] = []
        for position, connection_id in enumerate(connections_module.entries_of(record.assignments, job)):
            connection = known.get(connection_id)
            if connection is None:
                out.append(RouteEntry(position, connection_id, "unknown", True, "", None, connection_id, {}, lambda _entry: (routing.UNKNOWN_CONNECTION, "it is not a model connection any more"), {}))
                continue
            try:
                adapter, identity, dimensions = self._adapter(job, connection, image_source)
            except (ConfigurationError, StructuredAgentUnavailable, KeyError) as exc:
                out.append(RouteEntry(position, connection_id, connection["kind"], connections_module.is_cloud(connection), "", None, connection["label"], {},
                                      lambda _entry, why=str(exc)[:200]: (routing.UNKNOWN_CONNECTION, why), connection))
                continue
            out.append(RouteEntry(position, connection_id, connection["kind"], connections_module.is_cloud(connection), identity, adapter, connection["label"], dimensions,
                                  self._ready(job), connection))
        return out

    def key_gate(self, connection: Mapping[str, Any]) -> Refusal | None:
        """For a hosted API entry: the stored key must exist, be allowed for the entry's host, and not be one the provider refused.  Read from durable state now; never raises."""
        if connection.get("kind") != HOSTED_KIND:
            return None
        try:
            found = self.keys().refusal_for_use(str(connection.get("key")), connections_module.base_host(str(connection.get("base_url"))))
        except Exception as exc:  # noqa: BLE001 - fail closed
            return (routing.KEY_UNREADABLE, f"the stored key could not be checked ({type(exc).__name__}), so whether it may be used is not known")
        if found is None:
            return None
        return (routing.KEY_REFUSED if found[0] == "KEY_REFUSED" else routing.KEY_NOT_USABLE, found[1])

    def _ready(self, job: str) -> EntryCheck:
        def ready(entry: RouteEntry) -> Refusal | None:
            gate = self.key_gate(entry.connection)
            if gate is not None:
                return gate
            status = self.status(entry.connection, job)
            if status.ok:
                return None
            code = {jq.STALE: routing.STALE_IDENTITY, jq.EXPIRED: routing.EXPIRED, jq.IDENTITY_UNREADABLE: routing.IDENTITY_UNREADABLE}.get(status.state, routing.NOT_QUALIFIED)
            return code, status.words
        return ready

    # ---- the routers
    def planner_router(self, image_source: Pictures | None = None) -> PlannerRouter:
        return PlannerRouter(lambda: self.entries("planner", image_source=image_source))

    def review_router(self, image_source: Pictures | None = None) -> ReviewRouter:
        return ReviewRouter(lambda: self.entries("reviewer", image_source=image_source))

    def advice_router(self) -> AdviceRouter:
        return AdviceRouter(lambda: self.entries("approval_recommender"))

    def answer_router(self) -> AnswerRouter:
        return AnswerRouter(lambda: self.entries("answerer"))

    # ---- gates (read now, immediately before each entry)
    def cloud_gate(self, repository_id: str | None, *, chosen: bool = False, request_id: str | None = None, task_id: str | None = None) -> EntryCheck:
        """Skip a cloud entry unless the cloud decision for this project, read from durable state right now, allows it."""
        access = self.cloud()

        def gate(entry: RouteEntry) -> Refusal | None:
            if not entry.cloud:
                return None
            decision = access.decision(repository_id, chosen=chosen, request_id=request_id, task_id=task_id)
            return None if decision.allowed else (routing.CLOUD_NOT_ALLOWED, decision.words)
        return gate

    @staticmethod
    def local_only_gate() -> EntryCheck:
        def gate(entry: RouteEntry) -> Refusal | None:
            return (routing.LOCAL_ONLY, "this request was set to use local models only") if entry.cloud else None
        return gate

    @staticmethod
    def prepared_for_local_gate() -> EntryCheck:
        """Skip a cloud entry because the text of this call was prepared for local models only (the cloud decision read when the call started was no).  Placed after the cloud gate, so
        while cloud is still not allowed the reason named is the cloud decision's own words."""
        def gate(entry: RouteEntry) -> Refusal | None:
            return (routing.LOCAL_ONLY, "cloud was not allowed when this call started, so its text was prepared for local models only") if entry.cloud else None
        return gate

    def policy_gate(self, repository_id: str | None) -> EntryCheck | None:
        """S-X3: the operating profile's provider/model/runtime/machine allowlists of ``repository_id``, as a gate for any job's walk (the answerer, the sorter, the approval recommender).

        No repository, or one the registry does not know, has no profile and nothing to apply.  A profile that cannot be read or composed refuses every entry: it fails closed."""
        if not repository_id:
            return None
        from .errors import ConductorError
        from .profiles import OperatingPolicyRefusal, effective_policy_for
        controller = self._controller_provider()
        try:
            repository = controller.registry.get(repository_id)
        except ConductorError:
            return None
        try:
            effective = effective_policy_for(controller.policy_body, repository.policy_profile)
        except OperatingPolicyRefusal as exc:
            words = f"the operating policy for this project cannot be trusted ({str(exc)[:160]}), so no model was asked"
            return lambda entry: (routing.POLICY_ALLOWLIST, words)
        return self.allowlist_gate(effective if effective.allowlists else None)

    @staticmethod
    def allowlist_gate(effective: Any) -> EntryCheck:
        """The operating profile's provider/model/runtime/machine allowlists (FR-18), judged for the entry's own facts before any call."""
        def gate(entry: RouteEntry) -> Refusal | None:
            if effective is None:
                return None
            reason = effective.allowlist_refusal(dict(entry.dimensions))
            return None if reason is None else (routing.POLICY_ALLOWLIST, f"the operating policy does not allow it ({reason})")
        return gate

    @staticmethod
    def combine(*gates: EntryCheck | None) -> EntryCheck:
        active = [gate for gate in gates if gate is not None]

        def gate(entry: RouteEntry) -> Refusal | None:
            for item in active:
                refusal = item(entry)
                if refusal is not None:
                    return refusal
            return None
        return gate

    # ---- evidence
    @staticmethod
    def fitted_json(entries: list[dict[str, Any]], limit: int = 6000) -> str:
        """The entries as JSON that is always valid and within ``limit``: the error tails (issue 189) are halved until it fits, then dropped, and only then is an entry cut."""
        text = json.dumps(entries)
        tails = [item["detail"] for item in entries if isinstance(item.get("detail"), dict) and item["detail"].get("error_tail")]
        while len(text) > limit and tails:
            for detail in tails:
                shorter = detail["error_tail"][-(len(detail["error_tail"]) // 2):]
                if shorter:
                    detail["error_tail"] = shorter
                else:
                    detail.pop("error_tail")
            tails = [detail for detail in tails if detail.get("error_tail")]
            text = json.dumps(entries)
        while len(text) > limit and len(entries) > 1:
            entries = entries[:-1]
            text = json.dumps(entries)
        return text if len(text) <= limit else json.dumps(entries[:0])

    def record_evidence(self, trace: routing.Trace, subject_kind: str, subject_id: str, repository_id: str | None = None) -> None:
        """Keep which entry answered (or that none could), every skipped entry with its reason and every entry that was unavailable.  Visibility only: a failure never changes a call."""
        evidence = trace.evidence()
        try:
            with self.controller.db.transaction() as connection:
                connection.execute(
                    """INSERT INTO job_route_evidence(job,subject_kind,subject_id,repository_id,outcome,connection_id,list_position,cloud_route,list_digest,skipped_json,unavailable_json,recorded_at,
                                                      key_name,key_version)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (trace.job, subject_kind, subject_id[:200], repository_id, evidence["outcome"], evidence["connection_id"], evidence["list_position"],
                     None if evidence["cloud_route"] is None else int(evidence["cloud_route"]), trace.list_digest, json.dumps(evidence["skipped"])[:6000],
                     self.fitted_json(evidence["unavailable"]), self._clock().astimezone(UTC).isoformat(timespec="seconds"),
                     (evidence.get("key") or {}).get("name"), (evidence.get("key") or {}).get("version")))
        except Exception:  # noqa: BLE001 - evidence is visibility only
            return

    # ---- describing the lists (jobs show, Status, the "Jobs and their model lists" card)
    def overview(self, *, work_waiting: Mapping[str, bool] | None = None) -> dict[str, Any]:
        """Each job's list: every entry with its state, which one is in use, when its qualification ends; and the cloud state that decides whether cloud entries can be used."""
        record = self.record()
        cloud = record.state
        known = connections_module.by_id(record.connections)
        jobs = []
        for job in JOBS:
            entries = []
            in_use = None
            for position, connection_id in enumerate(connections_module.entries_of(record.assignments, job)):
                connection = known.get(connection_id)
                if connection is None:
                    entries.append({"position": position, "connection_id": connection_id, "label": connection_id, "kind": "unknown", "cloud": True, "state": jq.NOT_QUALIFIED,
                                    "words": "it is not a model connection any more", "usable": False, "expires_at": None, "days_left": None, "in_use": False})
                    continue
                status = self.status(connection, job) if record.readable else jq.QualificationStatus(jq.UNREADABLE, "the stored settings could not be read")
                cloud_ok = not connections_module.is_cloud(connection) or cloud == "on"
                words = status.words if cloud_ok else {"locked": "the air-gapped lock is on, so cloud routes are not used", "off": "cloud connections are off, so cloud routes are not used"}.get(
                    cloud, "the cloud settings could not be read, so cloud routes are not used")
                key_gate = self.key_gate(connection) if record.readable else None      # a hosted API's stored key: missing, bound to another host, or refused by the provider
                state = status.state if cloud_ok else "CLOUD_OFF"
                if cloud_ok and key_gate is not None:
                    state, words = key_gate[0], key_gate[1]
                usable = status.ok and cloud_ok and key_gate is None
                chosen = usable and in_use is None
                if chosen:
                    in_use = position
                entry = {"position": position, "connection_id": connection_id, "label": connection["label"], "kind": connection["kind"],
                         "cloud": connections_module.is_cloud(connection), "state": state, "words": words, "usable": usable,
                         "expires_at": status.expires_at, "days_left": status.days_left, "expiring": status.expiring, "in_use": chosen}
                if connection["kind"] == HOSTED_KIND:
                    entry["key"] = connection.get("key")
                entries.append(entry)
            assigned = bool(entries)
            waiting = bool((work_waiting or {}).get(job))
            jobs.append({"job": job, "title": JOB_WORDS[job], "does": connections_module.JOB_SENTENCE[job], "assigned": assigned, "entries": entries, "in_use": in_use,
                         "usable": in_use is not None, "work_waiting": waiting,
                         "list_words": connections_module.list_words(connections_module.entries_of(record.assignments, job), job, known)})
        return {"version": record.version, "readable": record.readable, "cloud_state": cloud, "connections": record.connections, "jobs": jobs}

    def held_roles_of(self, connection: Mapping[str, Any]) -> tuple[str, ...]:
        """The roles a local connection's endpoint already holds (none when it cannot be read)."""
        return held_roles(self.controller.settings, connection.get("endpoint_id"))

    # ---- checking a list before it is stored (the command line and the Status page use the same checks and words)
    def assignment_refusal(self, job: str, wanted: Sequence[str]) -> tuple[str, str] | None:
        """``(code, plain message)`` when this list cannot be assigned to the job: an entry that is not a model connection, or one that is not qualified for the job.  ``None`` when
        every entry may be listed.  A connection is used for a job only after it is qualified for that job, so nothing unqualified is ever stored."""
        record = self.record()
        known = connections_module.by_id(record.connections)
        unknown = [item for item in wanted if item not in known]
        if unknown:
            return ("JOB_UNKNOWN_CONNECTION", f"{', '.join(repr(item) for item in unknown)} {'is' if len(unknown) == 1 else 'are'} not a model connection. "
                                              "See them with: forgecommand models list. Nothing was changed.")
        unqualified = []
        for item in wanted:
            status = self.status(known[item], job)
            if not status.ok:
                if known[item]["kind"] == LOCAL_MODEL:
                    fix = endpoint_role_fix(str(known[item].get("endpoint_id") or "") or None, JOB_ROLES[job], self.held_roles_of(known[item]))
                else:
                    fix = f"qualify it with: forgecommand jobs qualify {item} {job}"
                unqualified.append(f"{item}: {status.words}." if fix.split(": ")[-1] in status.words else f"{item}: {status.words}. To use it, {fix}")
        if unqualified:
            return ("JOB_NOT_QUALIFIED", "A connection is used for a job only after it is qualified for that job, so nothing was changed. " + " | ".join(unqualified))
        return None


def waiting_subjects(reader: Any) -> dict[str, list[str]]:
    """Per job, the task ids whose work is waiting for it, from durable state (``reader.query`` reads it): tasks in automated review, tasks waiting for a person that have no advice
    yet, and the task of a reviewer call that found nobody to ask (D-167) while it is still waiting: the attempt is its task's latest and the task is still in the state the
    call is made from (review: AUTOMATED_REVIEW; environment review: READY_FOR_INTEGRATION).  A refusal for planning, steering or answering names no durable work: nothing.
    Never raises; unknown is "nothing waiting"."""
    out: dict[str, list[str]] = {job: [] for job in JOBS}
    try:
        out["reviewer"] = [r["task_id"] for r in reader.query("SELECT task_id FROM tasks WHERE state='AUTOMATED_REVIEW' ORDER BY task_id")]
        out["approval_recommender"] = [r["task_id"] for r in reader.query(
            "SELECT t.task_id FROM tasks t WHERE t.state='HUMAN_APPROVAL_REQUIRED' AND NOT EXISTS (SELECT 1 FROM approval_advice a WHERE a.task_id=t.task_id) ORDER BY t.task_id")]
        latest = reader.query("SELECT subject_kind,subject_id,outcome FROM job_route_evidence WHERE job='reviewer' AND subject_kind IN ('REVIEW','ENVIRONMENT_REVIEW') ORDER BY evidence_id DESC LIMIT 1")
        if latest and latest[0]["outcome"] == "NO_ROUTE":
            state = "AUTOMATED_REVIEW" if latest[0]["subject_kind"] == "REVIEW" else "READY_FOR_INTEGRATION"
            # The attempt must be its task's newest, and the task still in the calling state.
            for r in reader.query("SELECT t.task_id FROM attempts a JOIN tasks t ON t.task_id=a.task_id WHERE a.attempt_id=? AND t.state=? "
                                  "AND a.attempt_number=(SELECT MAX(attempt_number) FROM attempts WHERE task_id=a.task_id)", (latest[0]["subject_id"], state)):
                if r["task_id"] not in out["reviewer"]:
                    out["reviewer"].append(r["task_id"])
    except Exception:  # noqa: BLE001 - status is advisory
        return {job: [] for job in JOBS}
    return out


def work_waiting(reader: Any) -> dict[str, bool]:
    """Which jobs have work waiting for them: ``waiting_subjects`` says which work, this says whether any.  Never raises; unknown is "nothing waiting"."""
    return {job: bool(tasks) for job, tasks in waiting_subjects(reader).items()}
