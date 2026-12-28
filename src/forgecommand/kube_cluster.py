"""Kubernetes clusters as machines: the stored configuration, what has been proved about it, and the controller's way to the cluster's API (Stage 18b, D-037, D-045).

A cluster is one machine (``machine_identities.kind = 'KUBERNETES'``).  An administrator adds it (it has no enrollment code); it starts QUARANTINED and is approved through the same
``machine approve`` a worker is, after it has been **checked** (permissions, network policy, a probe pod) and its small test job has passed.  Every change of its configuration is a
new version; the cluster is dispatchable only while its newest version has passed its check and its test job.

The controller reaches the cluster's API through a ``ClusterGateway``: a client built from the stored configuration, with a short pause after a failure so a cluster that is down never
holds up the maintenance pass.  Everything the cluster says is evidence; nothing here changes a task.
"""
from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Mapping

from . import __version__
from .database import Database
from .errors import ConductorError
from .kube_api import KubeError, KubernetesApi, parse_server, status_message
from .kube_config import ClusterConfig, config_digest, from_stored
from .kube_pod_spec import REQUIRED_PERMISSIONS
from .machine_ca import MachineAuthorityError, check_machine_id
from .security import redact_text

POLICY_VERSION = "kubernetes-clusters"
REQUEST_SECONDS = 10.0
PAUSE_AFTER_FAILURE_SECONDS = 15.0


class ClusterError(ConductorError):
    """A plain refusal about a cluster.  Nothing was changed."""


_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def clean_text(value: Any, limit: int) -> str:
    """Untrusted words from a cluster, made safe to store and show: control characters gone, secrets redacted, whitespace collapsed, and cut to ``limit`` characters."""
    text = redact_text(_CONTROL.sub(" ", str(value if value is not None else "")))
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def clean_log(value: Any, limit: int) -> str:
    """The same for a log tail: lines are kept, the last ``limit`` bytes are shown."""
    text = redact_text(_CONTROL.sub(" ", str(value if value is not None else "").replace("\r", "")))
    lines = [line.rstrip() for line in text.split("\n")]
    joined = "\n".join(lines).strip("\n")
    encoded = joined.encode("utf-8")
    return joined if len(encoded) <= limit else "…" + encoded[-(limit - 3):].decode("utf-8", "ignore")


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


@dataclass(frozen=True)
class StoredConfig:
    cluster_id: str
    version: int
    config: ClusterConfig
    digest: str
    created_at: str
    created_by: str


class ClusterStore:
    def __init__(self, database: Database, *, clock: Callable[[], datetime] | None = None) -> None:
        self.db = database
        self._clock = clock or (lambda: datetime.now(UTC))

    def now(self) -> datetime:
        return self._clock().astimezone(UTC)

    # ---- reading
    def is_cluster(self, machine_id: str) -> bool:
        rows = self.db.query("SELECT 1 FROM machine_identities WHERE machine_id=? AND kind='KUBERNETES'", (machine_id,))
        return bool(rows)

    def ids(self) -> list[str]:
        return [str(row["machine_id"]) for row in self.db.query("SELECT machine_id FROM machine_identities WHERE kind='KUBERNETES' ORDER BY machine_id")]

    def identity(self, cluster_id: str) -> sqlite3.Row:
        rows = self.db.query("SELECT * FROM machine_identities WHERE machine_id=? AND kind='KUBERNETES'", (cluster_id,))
        if not rows:
            raise ClusterError(f"No cluster called {cluster_id!r} has been added. See the clusters there are: forgecommand cluster show")
        return rows[0]

    def current(self, cluster_id: str) -> StoredConfig:
        self.identity(cluster_id)
        rows = self.db.query("SELECT * FROM cluster_configs WHERE cluster_id=? ORDER BY version DESC LIMIT 1", (cluster_id,))
        return self._stored(rows[0])

    def version(self, cluster_id: str, version: int) -> StoredConfig:
        rows = self.db.query("SELECT * FROM cluster_configs WHERE cluster_id=? AND version=?", (cluster_id, version))
        if not rows:
            raise ClusterError(f"Cluster {cluster_id} has no configuration version {version}.")
        return self._stored(rows[0])

    @staticmethod
    def _stored(row: sqlite3.Row) -> StoredConfig:
        return StoredConfig(str(row["cluster_id"]), int(row["version"]), from_stored(row["config_json"]), str(row["config_digest"]), str(row["created_at"]), str(row["created_by"]))

    def versions(self, cluster_id: str) -> list[dict[str, Any]]:
        return [{"version": row["version"], "digest": row["config_digest"], "created_at": row["created_at"], "created_by": row["created_by"], "reason": row["reason"]}
                for row in self.db.query("SELECT version,config_digest,created_at,created_by,reason FROM cluster_configs WHERE cluster_id=? ORDER BY version DESC LIMIT 20", (cluster_id,))]

    # ---- adding and changing
    def add(self, cluster_id: str, config: ClusterConfig, *, actor: str, reason: str) -> dict[str, Any]:
        try:
            cluster_id = check_machine_id(cluster_id)
        except MachineAuthorityError as exc:
            raise ClusterError(str(exc)) from None
        now = _iso(self.now())
        digest = config.digest
        endpoints = self._endpoints(config, healthy=False)
        with self.db.transaction() as connection:
            if connection.execute("SELECT 1 FROM machine_identities WHERE machine_id=?", (cluster_id,)).fetchone() is not None:
                raise ClusterError(f"A machine called {cluster_id} already exists. Choose another ID for the cluster (for example {cluster_id}-2). Nothing was added.")
            connection.execute(
                "INSERT INTO machine_identities(machine_id,kind,state,qualification,token_id,enrolled_at,state_changed_at,facts_json,self_test_json,endpoints_json,last_contact_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (cluster_id, "KUBERNETES", "QUARANTINED", "NONE", None, now, now, json.dumps(config.facts(), sort_keys=True), "{}", json.dumps(endpoints, sort_keys=True), None))
            connection.execute("INSERT INTO cluster_configs(cluster_id,version,config_json,config_digest,based_on,created_at,created_by,reason) VALUES(?,?,?,?,?,?,?,?)",
                               (cluster_id, 1, json.dumps(config.body, sort_keys=True), digest, 0, now, actor[:128], reason[:300]))
            connection.execute("INSERT INTO machine_identity_events(machine_id,event_type,actor,reason,details_json,occurred_at) VALUES(?,?,?,?,?,?)",
                               (cluster_id, "ENROLLED", actor[:128], "an administrator added the cluster; it is quarantined until it is checked and approved",
                                json.dumps({"kind": "KUBERNETES", "config_digest": digest, "isolation": config.isolation}), now))
            self.db.audit(connection, actor=actor[:128], event_type="CLUSTER_ADDED", reason=reason[:300] or "a Kubernetes cluster was added", controller_version=__version__, policy_version=POLICY_VERSION,
                          details={"cluster_id": cluster_id, "config_digest": digest, "isolation": config.isolation}, correlation={"machine_id": cluster_id, "outcome_class": "SUCCEEDED"})
        return {"cluster_id": cluster_id, "version": 1, "config_digest": digest, "state": "QUARANTINED", "isolation": config.isolation}

    def change(self, cluster_id: str, config: ClusterConfig, *, actor: str, reason: str) -> dict[str, Any]:
        identity = self.identity(cluster_id)
        if identity["state"] in ("REFUSED", "REVOKED"):
            raise ClusterError(f"{cluster_id} is {identity['state'].lower()}, so its configuration cannot change. Add the cluster again under a new ID. Nothing was changed.")
        current = self.current(cluster_id)
        if current.digest == config.digest:
            return {"cluster_id": cluster_id, "version": current.version, "config_digest": current.digest, "changed": False}
        if identity["approval_json"] and json.loads(identity["approval_json"]).get("isolation") != config.isolation:
            raise ClusterError(f"{cluster_id} was approved for {json.loads(identity['approval_json'])['isolation']} isolation, and what a cluster is trusted with is decided when it is approved. "
                               "To use it with another isolation, revoke it and add it again under a new ID, so it is approved for what it now is. Nothing was changed.")
        now = _iso(self.now())
        version = current.version + 1
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO cluster_configs(cluster_id,version,config_json,config_digest,based_on,created_at,created_by,reason) VALUES(?,?,?,?,?,?,?,?)",
                               (cluster_id, version, json.dumps(config.body, sort_keys=True), config.digest, current.version, now, actor[:128], reason[:300]))
            connection.execute("UPDATE machine_identities SET facts_json=?,endpoints_json=? WHERE machine_id=?",
                               (json.dumps(config.facts(), sort_keys=True), json.dumps(self._endpoints(config, healthy=False), sort_keys=True), cluster_id))
            # The cluster is not dispatchable again until this version has been checked and has passed its test job (the next maintenance pass sees to the second).
            connection.execute("UPDATE worker_capabilities SET availability='UNAVAILABLE',dispatchable=0 WHERE machine_id=?", (cluster_id,))
            self.db.audit(connection, actor=actor[:128], event_type="CLUSTER_CHANGED", reason=reason[:300] or "a cluster's configuration changed", controller_version=__version__,
                          policy_version=POLICY_VERSION, details={"cluster_id": cluster_id, "version": version, "config_digest": config.digest, "was": current.digest},
                          correlation={"machine_id": cluster_id, "outcome_class": "SUCCEEDED"})
        return {"cluster_id": cluster_id, "version": version, "config_digest": config.digest, "changed": True}

    @staticmethod
    def _endpoints(config: ClusterConfig, *, healthy: bool | Mapping[str, bool]) -> list[dict[str, Any]]:
        return [{"name": item.name, "model_identity": item.model_identity, "served_model_id": item.served_model_id,
                 "healthy": bool(healthy.get(item.name)) if isinstance(healthy, Mapping) else bool(healthy), "context_capacity": item.context_capacity} for item in config.endpoints]

    def set_endpoint_health(self, cluster_id: str, config: ClusterConfig, healthy: Mapping[str, bool]) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET endpoints_json=?,last_report_at=? WHERE machine_id=? AND kind='KUBERNETES'",
                               (json.dumps(self._endpoints(config, healthy=healthy), sort_keys=True), _iso(self.now()), cluster_id))

    def record_policy_verdict(self, cluster_id: str, ok: bool, detail: str) -> None:
        """What the controller found when it last compared the cluster's network policy with the one expected (the controller's own verification, kept so a mismatch is seen everywhere)."""
        row = self.db.query("SELECT self_test_json FROM machine_identities WHERE machine_id=? AND kind='KUBERNETES'", (cluster_id,))
        if not row:
            return
        try:
            previous = json.loads(row[0]["self_test_json"] or "{}").get("network_policy") or {}
        except ValueError:
            previous = {}
        if previous.get("ok") is ok and previous.get("detail") == detail[:600]:
            return
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET self_test_json=? WHERE machine_id=? AND kind='KUBERNETES'",
                               (json.dumps({"network_policy": {"ok": bool(ok), "detail": detail[:600], "checked_at": _iso(self.now())}}, sort_keys=True), cluster_id))

    def touch(self, cluster_id: str) -> None:
        try:
            with self.db.transaction() as connection:
                connection.execute("UPDATE machine_identities SET last_contact_at=? WHERE machine_id=? AND kind='KUBERNETES'", (_iso(self.now()), cluster_id))
        except sqlite3.Error:
            pass

    # ---- what has been proved
    def record_check(self, cluster_id: str, stored: StoredConfig, kind: str, outcome: str, details: Mapping[str, Any], *, job_id: str | None = None, actor: str = "controller") -> int:
        with self.db.transaction() as connection:
            cursor = connection.execute(
                "INSERT INTO cluster_checks(cluster_id,config_version,config_digest,kind,outcome,job_id,details_json,checked_at,checked_by) VALUES(?,?,?,?,?,?,?,?,?)",
                (cluster_id, stored.version, stored.digest, kind, outcome, job_id, json.dumps(dict(details), sort_keys=True)[:16000], _iso(self.now()), actor[:128]))
            self.db.audit(connection, actor=actor[:128], event_type="CLUSTER_CHECKED" if kind == "CHECK" else "CLUSTER_TEST_JOB", reason=f"a cluster {kind.lower()} {outcome.lower()}",
                          controller_version=__version__, policy_version=POLICY_VERSION, details={"cluster_id": cluster_id, "version": stored.version, "job_id": job_id},
                          correlation={"machine_id": cluster_id, "outcome_class": "SUCCEEDED" if outcome == "PASSED" else "FAILED"})
            return int(cursor.lastrowid)

    def latest(self, cluster_id: str, kind: str, version: int | None = None) -> sqlite3.Row | None:
        if version is None:
            rows = self.db.query("SELECT * FROM cluster_checks WHERE cluster_id=? AND kind=? ORDER BY check_id DESC LIMIT 1", (cluster_id, kind))
        else:
            rows = self.db.query("SELECT * FROM cluster_checks WHERE cluster_id=? AND kind=? AND config_version=? ORDER BY check_id DESC LIMIT 1", (cluster_id, kind, version))
        return rows[0] if rows else None

    def standing(self, cluster_id: str) -> dict[str, Any]:
        """Whether the cluster may be given work, and if not, why in plain words with the command that fixes it."""
        identity = self.identity(cluster_id)
        stored = self.current(cluster_id)
        check = self.latest(cluster_id, "CHECK", stored.version)
        test = self.latest(cluster_id, "TEST", stored.version)
        approval = json.loads(identity["approval_json"]) if identity["approval_json"] else None
        reasons: list[str] = []
        if identity["state"] in ("REFUSED", "REVOKED"):
            reasons.append(f"the cluster is {identity['state'].lower()}")
        elif identity["state"] != "APPROVED":
            reasons.append("the cluster is not approved yet (check it first, then: forgecommand machine approve --machine-id %s ...)" % cluster_id)
        if check is None or check["outcome"] != "PASSED":
            reasons.append(f"configuration version {stored.version} has not passed its check (forgecommand cluster check --cluster-id {cluster_id})" if check is None
                           else f"the check of configuration version {stored.version} did not pass (forgecommand cluster check --cluster-id {cluster_id})")
        if identity["state"] == "APPROVED" and (test is None or test["outcome"] != "PASSED"):
            reasons.append(f"configuration version {stored.version} has not passed its test job yet (the controller runs it once the check has passed)")
        if approval is not None and approval.get("isolation") not in (None, stored.config.isolation):
            reasons.append("the cluster's isolation differs from what it was approved for")
        try:
            verdict = (json.loads(identity["self_test_json"] or "{}").get("network_policy") or {})
        except ValueError:
            verdict = {}
        if verdict.get("ok") is False:
            reasons.append("the cluster's network policy is not the one expected: " + str(verdict.get("detail") or "it differs"))
        return {"ready": not reasons, "reasons": reasons, "version": stored.version, "config_digest": stored.digest, "isolation": stored.config.isolation,
                "check": None if check is None else {"outcome": check["outcome"], "checked_at": check["checked_at"]},
                "test": None if test is None else {"outcome": test["outcome"], "checked_at": test["checked_at"], "job_id": test["job_id"]}}


# ---------------------------------------------------------------------------------------------- the controller's way to a cluster's API

ApiFactory = Callable[[ClusterConfig, str], KubernetesApi]


class ClusterGateway:
    """The API of one cluster, from its stored configuration.  After a failure it answers 'down' for a few seconds without trying, so a cluster that is unreachable costs the maintenance
    pass nothing; a configuration change builds a new client."""

    def __init__(self, store: ClusterStore, cluster_id: str, *, keys: Callable[[], Any] | None = None, api_factory: ApiFactory | None = None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.store, self.cluster_id = store, cluster_id
        self._keys, self._factory, self._clock = keys, api_factory, clock
        self._built: tuple[str, KubernetesApi] | None = None
        self._down_until = 0.0
        self._lock = threading.Lock()

    def config(self) -> StoredConfig:
        return self.store.current(self.cluster_id)

    def api(self, stored: StoredConfig | None = None) -> KubernetesApi:
        stored = stored or self.config()
        with self._lock:
            if self._built is None or self._built[0] != stored.digest:
                self._built = (stored.digest, self._build(stored.config))
            return self._built[1]

    def _build(self, config: ClusterConfig) -> KubernetesApi:
        if self._factory is not None:
            return self._factory(config, self.cluster_id)
        access = config.access
        if access["mode"] == "in-cluster":
            api = KubernetesApi.in_cluster(timeout=REQUEST_SECONDS)
            return api
        server = access["server"]
        host, _port = parse_server(server)
        key = access["key"]
        return KubernetesApi.outside(server, ca_pem=access["ca_certificate_pem"], token=self._token_reader(key, host), namespace=config.namespace, timeout=REQUEST_SECONDS)

    def _token_reader(self, key: str, host: str) -> Callable[[], str]:
        def read() -> str:
            if self._keys is None:
                raise KubeError("this controller has no key store to read the cluster's token from")
            store = self._keys()
            refusal = store.refusal_for_use(key, host)
            if refusal is not None:
                raise KubeError(f"the cluster's token cannot be used: {refusal[1]}")
            try:
                return store.resolve(key, host=host).value.reveal().strip()
            except ConductorError as exc:
                raise KubeError(f"the cluster's token cannot be read: {str(exc)[:200]}") from None
        return read

    # ---- being down
    @property
    def is_down(self) -> bool:
        return self._clock() < self._down_until

    def failed(self) -> None:
        self._down_until = self._clock() + PAUSE_AFTER_FAILURE_SECONDS

    def recovered(self) -> None:
        self._down_until = 0.0

    def call(self, action: Callable[[KubernetesApi, str], Any]) -> Any:
        """Run ``action(api, namespace)``; a failure of the connection starts the pause, and raises a plain ``KubeError``."""
        if self.is_down:
            raise KubeError("the cluster did not answer a moment ago; the controller waits a few seconds before asking again", reason="paused")
        stored = self.config()
        try:
            result = action(self.api(stored), stored.config.namespace)
        except KubeError as exc:
            if exc.status in (None, 401) and exc.reason != "paused":
                self.failed()
            raise
        self.recovered()
        return result


def permission_gaps(api: KubernetesApi, namespace: str, required: tuple[tuple[str, str, str], ...] = REQUIRED_PERMISSIONS) -> list[str]:
    """Ask the API (SelfSubjectAccessReview, which every authenticated caller may make) which of the required permissions are missing, as 'verb resource'."""
    missing: list[str] = []
    for group, resource, verb in required:
        name, _, subresource = resource.partition("/")
        attributes: dict[str, Any] = {"namespace": namespace, "verb": verb, "group": group, "resource": name}
        if subresource:
            attributes["subresource"] = subresource
        status, answer = api.request("POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", {
            "apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview", "spec": {"resourceAttributes": attributes}})
        allowed = isinstance(answer, dict) and isinstance(answer.get("status"), dict) and answer["status"].get("allowed") is True
        if status not in (200, 201) or not allowed:
            missing.append(f"{verb} {resource}")
    return missing


def describe_cluster(database: Database, store: ClusterStore, cluster_id: str, *, detail: bool = False) -> dict[str, Any]:
    """Where one cluster stands, in the controller's own records (what an administrator reads before and after approving it)."""
    from .kube_pod_spec import build_network_policy, policy_name, policy_spec_digest
    identity = store.identity(cluster_id)
    stored = store.current(cluster_id)
    standing = store.standing(cluster_id)
    approval = json.loads(identity["approval_json"]) if identity["approval_json"] else None
    running = database.query("SELECT COUNT(*) FROM worker_jobs WHERE machine_id=? AND state IN ('GRANTED','ACCEPTED')", (cluster_id,))[0][0]
    waiting = database.query("SELECT COUNT(*) FROM worker_jobs WHERE machine_id=? AND state='OFFERED'", (cluster_id,))[0][0]
    config = stored.config
    summary: dict[str, Any] = {
        "cluster_id": cluster_id, "kind": "KUBERNETES", "state": identity["state"], "qualification": identity["qualification"], "isolation": config.isolation,
        "lower_trust": config.isolation == "pod-only", "lower_trust_words": "lower trust: no user namespace" if config.isolation == "pod-only" else None,
        "configuration_version": stored.version, "config_digest": stored.digest, "namespace": config.namespace, "image": config.image, "access": config.describe_access(),
        "last_check": standing["check"], "last_test": standing["test"], "ready": standing["ready"], "not_ready_because": standing["reasons"],
        "pods_running": int(running), "pods_waiting": int(waiting), "pods_limit": None if approval is None else approval.get("concurrency"),
        "trust_zone": None if approval is None else approval.get("trust_zone"), "repositories": [] if approval is None else approval.get("repositories", []),
        "last_contact_at": identity["last_contact_at"],
        "approved_configuration_version": None if approval is None else approval.get("config_version"),
    }
    approved = summary["approved_configuration_version"]
    if approved is not None and approved != stored.version:
        summary["approval_note"] = (f"approved for configuration version {approved}; version {stored.version} is the current one, and no step runs on it until it has passed its check and its test job "
                                    "(the approval itself is not changed by a new version)")
    if detail:
        summary.update({"configuration": config.public() | {"access": {key: ("<certificate>" if key == "ca_certificate_pem" else value) for key, value in config.access.items()}},
                        "versions": store.versions(cluster_id), "model_endpoints": json.loads(identity["endpoints_json"]),
                        "network_policy": policy_name(cluster_id), "network_policy_digest": policy_spec_digest(build_network_policy(config, cluster_id))})
    return summary
