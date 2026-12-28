"""The Kubernetes adapter: a step as a Job in a cluster (Stage 18b, D-037, D-045).

It is installed by ``serve`` as a **router in front of the pull adapter**: a machine that is a cluster is handled here, every other machine is the pull adapter's, unchanged.  A step on a
cluster is the 18a step plus a Job:

* ``prepare_inputs`` stages what the pull adapter stages (the packet, the base commit's bundle, and no documents unless the cluster is managed) after the controller has checked that the
  cluster is ready, that the network policy is exactly the one it expects, and that the cluster would admit the pod (a create with ``dryRun=All``);
* ``launch`` offers the step exactly as the pull adapter does, mints the step's one-use job token and creates the Job (a 409 is resolved by reading the Job's own annotation);
* ``inspect`` adds what the cluster says (failed, out of memory, deadline, unschedulable past the time a pod has to start, the wrong image) to the evidence the pod itself sent;
* a stop is the heartbeat command first and, after a short grace, ``DELETE ... propagationPolicy=Background``; **the step is ABSENT only when the Job answers 404 and no pod carries its
  label**;
* an image other than the configured digest refuses the result.

Everything the cluster says is evidence.  This adapter changes the rows of ``worker_jobs`` and nothing else; only the controller's maintenance turns evidence into a change of a task.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import quote

from . import __version__
from .enrollment import JOB_CERT_FINISH_GRACE_SECONDS
from .errors import ConductorError
from .kube_api import KubeError, KubernetesApi, status_message
from .kube_cluster import ClusterGateway, ClusterStore, StoredConfig, clean_text
from .kube_config import ClusterConfig, image_digest_of
from .kube_pod_spec import ANNOTATION_JOB, CONTAINER_NAME, LABEL_JOB, SANDBOX_PROFILE, build_job, build_network_policy, grants_traffic, job_hash, job_name, policy_name, policy_spec_digest, selects_worker_pods
from .machines import InspectResult, InspectState, LaunchReceipt, MachineContactError, ReadinessObservation
from .pod_tokens import PodIdentity, PodTokens
from .pull_adapter import CONTACT_FRESH_SECONDS, PullAdapter
from .security import redact_text

CANCEL_GRACE_SECONDS = 30          # the pod is asked to stop through its heartbeat; after this the controller removes the Job itself
POD_ENDED_SETTLE_SECONDS = 30      # a pod the cluster says has ended, without a word from the pod, is given this long to deliver before the step is stopped
POLICY_CACHE_SECONDS = 20
REFUSAL_PAUSE_SECONDS = 60
MAX_REAP_PER_PASS = 8
IMAGE_UNKNOWN_SECONDS = 300      # a result is refused when the cluster has not named the pod's image this long after the pod finished
CREATE_ATTEMPTS = 3
POD_CONTACT_WORDS = "from the cluster (untrusted)"


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


class KubeAdapter:
    """The router.  ``pull`` is the PullAdapter; every attribute this class does not define is the pull adapter's."""

    def __init__(self, pull: PullAdapter, *, store: ClusterStore | None = None, keys: Callable[[], Any] | None = None, api_factory: Callable[[ClusterConfig, str], KubernetesApi] | None = None,
                 authority: Any = None, clock: Callable[[], datetime] | None = None, mono: Callable[[], float] = time.monotonic) -> None:
        self.pull = pull
        self.db = pull.db
        self._clock = clock or pull._clock
        self.store = store or ClusterStore(pull.db, clock=self._clock)
        self.authority = authority
        self._keys, self._api_factory, self._mono = keys, api_factory, mono
        self.tokens = PodTokens(pull.db, authority, clock=self._clock) if authority is not None else None
        self._gateways: dict[str, ClusterGateway] = {}
        self._gateway_lock = threading.Lock()
        self._policy_ok: dict[str, tuple[float, str, str]] = {}      # cluster -> (checked at, config digest, the policy digest that was verified)
        self._refused: dict[str, tuple[float, str]] = {}             # cluster -> (until, the words)

    def __getattr__(self, name: str) -> Any:
        if name == "pull" or name.startswith("__"):
            raise AttributeError(name)
        return getattr(self.pull, name)

    # ---- helpers
    def now(self) -> datetime:
        return self._clock().astimezone(UTC)

    def _stamp(self, offset: float = 0.0) -> str:
        return _iso(self.now() + timedelta(seconds=offset))

    def is_cluster(self, machine_id: str) -> bool:
        return self.store.is_cluster(machine_id)

    def gateway(self, cluster_id: str) -> ClusterGateway:
        with self._gateway_lock:
            found = self._gateways.get(cluster_id)
            if found is None:
                found = self._gateways[cluster_id] = ClusterGateway(self.store, cluster_id, keys=self._keys, api_factory=self._api_factory, clock=self._mono)
            return found

    def _fingerprint(self) -> str:
        if self.authority is None:
            raise ConductorError("this controller has no machine authority, so a pod cannot be told which controller to trust; nothing was started")
        return self.authority.ensure()

    # ---- before anything is owned
    def prepare_inputs(self, machine_id: str, *, packet: Mapping[str, Any], capability: Mapping[str, Any]) -> dict[str, Any]:
        if not self.is_cluster(machine_id):
            return self.pull.prepare_inputs(machine_id, packet=packet, capability=capability)
        standing = self.store.standing(machine_id)
        if not standing["ready"]:
            raise ConductorError(f"cluster {machine_id} is not ready to run steps: " + "; ".join(standing["reasons"]) + ". Nothing was started.")
        self._raise_if_paused(machine_id)
        waiting = self.capacity_words(machine_id, excluding=str(packet["dispatch_id"]))
        if waiting is not None:
            raise ConductorError(waiting + " Nothing was started.")
        stored = self.store.current(machine_id)
        try:
            self._verify_policy(machine_id, stored)
            self._dry_run(machine_id, stored, str(packet["dispatch_id"]))
        except ConductorError as exc:
            self._refused[machine_id] = (self._mono() + REFUSAL_PAUSE_SECONDS, str(exc))
            raise
        self._refused.pop(machine_id, None)
        return self.pull.prepare_inputs(machine_id, packet=packet, capability=capability)

    def pods_in_flight(self, cluster_id: str, *, excluding: str | None = None) -> int:
        """The pods of this cluster that may be running or are not yet confirmed gone: every step that is offered, running, silent, stopped or withdrawn whose Job has not been seen to be
        gone.  A step the controller has moved on from (a silent pod's claim is released) still counts until the cluster confirms its pod is gone."""
        rows = self.db.query(
            "SELECT COUNT(*) n FROM pod_job_tokens t JOIN worker_jobs j ON j.job_id=t.job_id WHERE t.cluster_id=? AND t.job_gone_at IS NULL AND j.job_id<>? "
            "AND j.state IN ('OFFERED','GRANTED','ACCEPTED','SILENT','STOPPED','WITHDRAWN')", (cluster_id, excluding or ""))
        return int(rows[0]["n"])

    def capacity_words(self, cluster_id: str, *, excluding: str | None = None) -> str | None:
        """Plain words when this cluster already holds as many pods as it was approved for (counting pods that were left behind and are not yet confirmed gone), else ``None``."""
        identity = self.store.identity(cluster_id)
        try:
            allowed = int(json.loads(identity["approval_json"] or "{}").get("concurrency") or 1)
        except (ValueError, TypeError):
            allowed = 1
        running = self.pods_in_flight(cluster_id, excluding=excluding)
        if running + 1 <= allowed:
            return None
        return (f"cluster {cluster_id} already holds {running} pod{'s' if running != 1 else ''} (it is approved for {allowed} at a time), and a pod that went quiet counts until the cluster "
                "confirms it is gone. The controller starts the next one when there is room.")

    def _raise_if_paused(self, cluster_id: str) -> None:
        refused = self._refused.get(cluster_id)
        if refused is not None and refused[0] > self._mono():
            raise ConductorError(refused[1] + " (The controller asks the cluster again in a minute.)")
        self._refused.pop(cluster_id, None)

    def _verify_policy(self, cluster_id: str, stored: StoredConfig) -> None:
        """The network policy is applied by the cluster's operator; the controller verifies it before each Job: its effect must be exactly the one expected, and no other policy that
        selects the worker pods may allow any egress."""
        cached = self._policy_ok.get(cluster_id)
        if cached is not None and cached[1] == stored.digest and self._mono() - cached[0] < POLICY_CACHE_SECONDS:
            return
        problem = self.policy_problem(cluster_id, stored)
        if problem is not None:
            raise ConductorError(problem + " Nothing was started.")
        self._policy_ok[cluster_id] = (self._mono(), stored.digest, "")

    def policy_problem(self, cluster_id: str, stored: StoredConfig) -> str | None:
        """Plain words when the cluster's network policy is not the expected one, else ``None``.  The verdict is kept, so a mismatch makes the cluster undispatchable until it is put right."""
        problem = self._policy_problem(cluster_id, stored)
        self.store.record_policy_verdict(cluster_id, problem is None, problem or "")
        return problem

    def verify_policies(self) -> list[str]:
        """The maintenance pass: compare each approved cluster's network policy with the expected one (at most every 20 seconds), so a policy that is changed while no step is launching is seen."""
        problems: list[str] = []
        for row in self.db.query("SELECT machine_id FROM machine_identities WHERE kind='KUBERNETES' AND (state='APPROVED' OR (state='QUARANTINED' AND approval_json IS NOT NULL))"):
            cluster_id = str(row["machine_id"])
            cached = self._policy_ok.get(cluster_id)
            stored = self.store.current(cluster_id)
            if cached is not None and cached[1] == stored.digest and self._mono() - cached[0] < POLICY_CACHE_SECONDS:
                continue
            problem = self.policy_problem(cluster_id, stored)
            if problem is None:
                self._policy_ok[cluster_id] = (self._mono(), stored.digest, "")
            else:
                self._policy_ok.pop(cluster_id, None)
                problems.append(cluster_id)
        return problems

    def _policy_problem(self, cluster_id: str, stored: StoredConfig) -> str | None:
        expected = build_network_policy(stored.config, cluster_id)
        wanted = policy_spec_digest(expected)
        try:
            status, answer = self.gateway(cluster_id).call(lambda api, namespace: api.request("GET", f"/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies"))
        except KubeError as exc:
            return f"The cluster's network policy could not be read ({str(exc)[:160]}), so it cannot be checked."
        items = answer.get("items") if isinstance(answer, Mapping) else None
        if status != 200 or not isinstance(items, list):
            return "The cluster's network policies could not be read, so the network restriction cannot be checked."
        ours = [item for item in items if isinstance(item, Mapping) and (item.get("metadata") or {}).get("name") == policy_name(cluster_id)]
        if not ours:
            return (f"The cluster has no network policy {policy_name(cluster_id)} in namespace {stored.config.namespace}. Without it a pod could reach more than its model servers and the controller. "
                    f"Have the cluster's operator apply the one printed by `forgecommand cluster policy --print --cluster-id {cluster_id}`.")
        if policy_spec_digest(ours[0]) != wanted:
            return (f"The network policy {policy_name(cluster_id)} in the cluster is not the one this cluster's configuration needs (its rules differ), so a pod could reach something it must not "
                    f"or lose something it needs. Have the cluster's operator apply the one printed by `forgecommand cluster policy --print --cluster-id {cluster_id}`.")
        for item in items:
            if not isinstance(item, Mapping) or item in ours:
                continue
            if selects_worker_pods(item, cluster_id) and grants_traffic(item):
                other = (item.get("metadata") or {}).get("name", "another policy")
                return (f"Another network policy in the namespace ({clean_text(other, 80)}) selects the worker pods and allows traffic of its own (in or out), so a pod could reach, or be reached, more than the policy "
                        f"{policy_name(cluster_id)} allows. Have the cluster's operator narrow it so it does not select the pods labeled forgecommand-cluster={cluster_id}.")
        return None

    def _dry_run(self, cluster_id: str, stored: StoredConfig, job_id: str) -> None:
        """Ask the cluster whether it would admit the pod (nothing is created), so a refusal comes back in plain words while the step has not started."""
        manifest = build_job(stored.config, cluster_id, job_id, token="dry-run-credential-is-never-used", fingerprint=self._fingerprint())
        try:
            status, answer = self.gateway(cluster_id).call(
                lambda api, namespace: api.request("POST", f"/apis/batch/v1/namespaces/{namespace}/jobs?dryRun=All", manifest, expect=(403, 409, 422)))
        except KubeError as exc:
            raise ConductorError(f"The cluster could not be asked whether it would admit the pod ({str(exc)[:200]}). Nothing was started.") from None
        if status in (200, 201, 409):
            return
        raise ConductorError(self.refusal_words(status, answer, dry_run=True))

    @staticmethod
    def refusal_words(status: int, answer: Any, *, dry_run: bool = False) -> str:
        said = status_message(answer)
        if status == 403 and "exceeded quota" in said.lower():
            return f"The cluster's quota is used up, so it will not make another pod now ({said}). Ask the cluster's operator to raise the quota, or wait for running steps to finish. The step has not started."
        if status == 403 and ("cannot create" in said.lower() or "is forbidden: user" in said.lower()):
            return (f"The account the controller uses is not allowed to create Jobs there ({said}). Print the permissions it needs with `forgecommand cluster rbac --print`, have the cluster's "
                    "operator apply them, then check the cluster again. The step has not started.")
        if status == 403:
            return f"The cluster refused the pod before it started: {said or 'an admission rule said no'}. Ask the cluster's operator which rule it is. The step has not started."
        if status == 422:
            return f"The cluster rejected the pod's description: {said}. Check the cluster's configuration (forgecommand cluster show). The step has not started."
        return f"The cluster refused to create the pod (status {status}: {said}). The step has not started."

    # ---- launch
    def create_job(self, connection: sqlite3.Connection, **fields: Any) -> bool:
        return self.pull.create_job(connection, **fields)

    def launch(self, machine_id: str, *, dispatch_id: str, runner_id: str, packet_digest: str) -> LaunchReceipt:
        receipt = self.pull.launch(machine_id, dispatch_id=dispatch_id, runner_id=runner_id, packet_digest=packet_digest)
        if not self.is_cluster(machine_id):
            return receipt
        self.launch_pod(dispatch_id)
        return LaunchReceipt(runner_id, f"pod-{dispatch_id}", receipt.idempotent, None)

    def launch_pod(self, job_id: str) -> bool:
        """Create the Job of an offered step (idempotent: a step that already has its Job is left alone).  True when a Job exists for it afterwards."""
        rows = self.db.query("SELECT * FROM worker_jobs WHERE job_id=?", (job_id,))
        if not rows or rows[0]["state"] != "OFFERED":
            return False
        job = rows[0]
        cluster_id = str(job["machine_id"])
        if self.tokens is None or not self.is_cluster(cluster_id):
            return False
        existing = self.tokens.row_for_job(job_id)
        if existing is not None:
            return existing["state"] != "VOID"
        stored = self.store.current(cluster_id)
        name = job_name(job_id)
        with self.db.transaction() as connection:
            token = self.tokens.mint(connection, job_id=job_id, cluster_id=cluster_id, config_version=stored.version, config_digest=stored.digest, job_name=name,
                                     window_seconds=stored.config.start_window_seconds)
        manifest = build_job(stored.config, cluster_id, job_id, token=token, fingerprint=self._fingerprint())
        try:
            status, answer = self._create_with_retries(cluster_id, manifest)
        except KubeError as exc:
            # Whether the Job exists is unknown: the step is held and reconciled (the pod, if there is one, redeems its token; if none does in time the Job is removed and confirmed gone).
            raise ConductorError(f"The cluster could not be reached to create the pod ({str(exc)[:160]}); whether it was created is not known, so the step is held until the controller finds out.") from None
        if status in (200, 201):
            self._remember_job(job_id, answer)
            return True
        if status == 409:
            found = self._existing_job(cluster_id, name)
            if found is not None and (found.get("metadata") or {}).get("annotations", {}).get(ANNOTATION_JOB) == job_id[:128]:
                self._remember_job(job_id, found)
                return True
            self._withdraw(job_id, "A Job with this step's name already exists in the cluster and is not this step's, so the step was not started. Remove it (or ask the cluster's operator to).")
            return False
        self._withdraw(job_id, self.refusal_words(status, answer))
        return False

    def _create_with_retries(self, cluster_id: str, manifest: Mapping[str, Any]) -> tuple[int, Any]:
        """Create the Job, asking again a couple of times when the cluster cannot be reached or answers with a server error (creating is safe to repeat: a 409 is resolved by reading the
        Job's own annotation), so a moment's trouble costs a moment and not the whole time a pod has to start."""
        last: KubeError | None = None
        for attempt in range(CREATE_ATTEMPTS):
            try:
                return self.gateway(cluster_id).call(lambda api, namespace: api.request("POST", f"/apis/batch/v1/namespaces/{namespace}/jobs", manifest, expect=(403, 409, 422)))
            except KubeError as exc:
                last = exc
                if exc.status is not None and exc.status < 500:
                    raise
                time.sleep(min(2.0, 0.5 * (attempt + 1)))
                self.gateway(cluster_id)._down_until = 0.0        # (a failed call pauses the gateway; this retry is the controller's own and goes straight away)
        assert last is not None
        raise last

    def _existing_job(self, cluster_id: str, name: str) -> Mapping[str, Any] | None:
        try:
            status, answer = self.gateway(cluster_id).call(lambda api, namespace: api.request("GET", f"/apis/batch/v1/namespaces/{namespace}/jobs/{name}"))
        except KubeError:
            return None
        return answer if status == 200 and isinstance(answer, Mapping) else None

    def _remember_job(self, job_id: str, answer: Any) -> None:
        uid = (answer.get("metadata") or {}).get("uid") if isinstance(answer, Mapping) else None
        if isinstance(uid, str) and uid:
            with self.db.transaction() as connection:
                connection.execute("UPDATE pod_job_tokens SET job_uid=? WHERE job_id=? AND job_uid IS NULL", (uid[:128], job_id))

    def _withdraw(self, job_id: str, proof: str) -> bool:
        """The step provably never ran: its token is void and the job is withdrawn with the reason in plain words."""
        with self.db.transaction() as connection:
            moved = connection.execute("UPDATE worker_jobs SET state='WITHDRAWN',stopped_at=?,stop_proof=?,stop_kind='never-accepted' WHERE job_id=? AND state='OFFERED'",
                                       (self._stamp(), redact_text(" ".join(proof.split()))[:500], job_id)).rowcount
            if self.tokens is not None:
                self.tokens.void(connection, job_id, redact_text(" ".join(proof.split()))[:400])
        return moved == 1

    # ---- what the controller keeps doing for clusters (the maintenance pass)
    def launch_offered_tests(self) -> list[str]:
        """The machine test jobs that were offered to a cluster get their Job (the approval flow only records them as offered)."""
        launched: list[str] = []
        for row in self.db.query("SELECT j.job_id,j.machine_id FROM worker_jobs j JOIN machine_identities i ON i.machine_id=j.machine_id WHERE i.kind='KUBERNETES' AND j.kind='MACHINE_TEST' AND j.state='OFFERED' "
                                 "AND NOT EXISTS (SELECT 1 FROM pod_job_tokens t WHERE t.job_id=j.job_id)"):
            job_id, cluster_id = str(row["job_id"]), str(row["machine_id"])
            try:
                if self.capacity_words(cluster_id, excluding=job_id) is not None:
                    continue          # the next pass tries again when a pod has gone
                self._raise_if_paused(cluster_id)
                stored = self.store.current(cluster_id)
                try:
                    self._verify_policy(cluster_id, stored)       # the test job's pod gets the same checks as a step's: the network policy, and the cluster's own admission (a dry run)
                    self._dry_run(cluster_id, stored, job_id)
                except ConductorError as exc:
                    self._refused[cluster_id] = (self._mono() + REFUSAL_PAUSE_SECONDS, str(exc))
                    continue
                self._refused.pop(cluster_id, None)
                if self.launch_pod(job_id):
                    launched.append(job_id)
            except ConductorError:
                continue
        return launched

    def reap(self) -> list[str]:
        """Remove the Jobs of steps that ended without the pod finishing them (silent, stopped, withdrawn), and confirm they are gone.  A pod that went silent loses its partial work
        with its storage; that loss is recorded."""
        removed: list[str] = []
        with self.db.transaction() as connection:         # a pod's certificate is good, after its result is delivered, only for sending that result again for two minutes; then it is revoked
            connection.execute("UPDATE machine_certificates SET state='REVOKED' WHERE state IN ('CURRENT','SUPERSEDED') AND job_id IN (SELECT job_id FROM worker_jobs WHERE state='FINISHED' AND finished_at<=?)",
                               (self._stamp(-JOB_CERT_FINISH_GRACE_SECONDS),))
        rows = self.db.query(
            "SELECT t.*,j.state job_state,j.machine_id,j.kind job_kind,j.stop_kind FROM pod_job_tokens t JOIN worker_jobs j ON j.job_id=t.job_id "
            "WHERE t.job_gone_at IS NULL AND j.state IN ('SILENT','STOPPED','WITHDRAWN') ORDER BY t.issued_at LIMIT ?", (MAX_REAP_PER_PASS,))
        for token in rows:
            try:
                gone = self._ensure_gone(token)
            except ConductorError:
                continue
            if gone:
                removed.append(str(token["job_id"]))
                if token["job_state"] == "SILENT":
                    self._record_loss(token)
        return removed

    def _record_loss(self, token: sqlite3.Row) -> None:
        partial = self.db.query("SELECT 1 FROM worker_job_artifacts WHERE job_id=? AND name='partial'", (token["job_id"],))
        if partial:
            return
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="controller", event_type="POD_PARTIAL_WORK_LOST", reason="a pod went silent and was removed; its working storage went with it, so its partial work is lost",
                          controller_version=__version__, policy_version="kubernetes-clusters", details={"job_id": token["job_id"], "cluster_id": token["cluster_id"]},
                          correlation={"machine_id": token["cluster_id"], "dispatch_id": token["job_id"], "outcome_class": "DEFERRED"})

    # ---- the cluster's word on a pod
    def pod_verifier(self, token: sqlite3.Row) -> PodIdentity | None:
        """Which pod does the cluster say is the Job's pod, and is it running?  (Used when a pod redeems its token.)  ``None`` when the cluster cannot say yet: the pod is not made, not
        scheduled, not started or its image is not named.  A credential is never handed to a pod that is only Pending - its name and uid can be read from the Job - so the answer is a
        pod that is *Running* with its one container started and its image named, whose specification is what the controller asked for, or a plain reason it is not."""
        cluster_id, name = str(token["cluster_id"]), str(token["job_name"])
        stored = self.store.version(cluster_id, int(token["config_version"]))
        job_uid = token["job_uid"]

        def ask(api: KubernetesApi, namespace: str) -> list[Mapping[str, Any]]:
            status, answer = api.request("GET", f"/api/v1/namespaces/{namespace}/pods?labelSelector={LABEL_JOB}%3D{job_hash(str(token['job_id']))}")
            items = answer.get("items") if isinstance(answer, Mapping) else None
            return [item for item in items if isinstance(item, Mapping)] if status == 200 and isinstance(items, list) else []

        try:
            found = self.gateway(cluster_id).call(ask)
        except KubeError:
            return None

        def owned(pod: Mapping[str, Any]) -> bool:
            owners = [item for item in (pod.get("metadata") or {}).get("ownerReferences") or [] if isinstance(item, Mapping) and item.get("kind") == "Job" and item.get("name") == name]
            return bool(owners) and (not job_uid or owners[0].get("uid") == job_uid)

        mine = [pod for pod in found if owned(pod)]          # (a pod that only carries the Job's label is not the Job's pod and is ignored)
        if len(mine) > 1:
            mine = [pod for pod in mine if (pod.get("status") or {}).get("phase") in ("Pending", "Running")]
        if len(mine) != 1:
            return None
        pod = mine[0]
        meta, status = pod.get("metadata") or {}, pod.get("status") or {}
        job_owner = next(item for item in meta.get("ownerReferences") or [] if isinstance(item, Mapping) and item.get("kind") == "Job")
        identity = (str(meta.get("name") or ""), str(meta.get("uid") or ""), job_owner.get("uid"))
        try:
            expected = build_job(stored.config, cluster_id, str(token["job_id"]), token="not-the-credential", fingerprint=self._fingerprint())["spec"]["template"]["spec"]
        except ConductorError:
            return None
        problem = pod_spec_problem(pod.get("spec") or {}, expected)
        if problem is not None:
            return PodIdentity(*identity, None, status.get("podIP"), problem)
        agent = next((item for item in status.get("containerStatuses") or [] if isinstance(item, Mapping) and item.get("name") == CONTAINER_NAME), None)
        running = (status.get("phase") == "Running" and agent is not None and isinstance(agent.get("state"), Mapping) and "running" in agent["state"] and bool(agent.get("imageID")))
        if not running:
            return PodIdentity(*identity, None, status.get("podIP"), None, False)       # (the pod is there, and which pod it is can be told; it is not running its image yet)
        return PodIdentity(*identity, str(agent["imageID"]), status.get("podIP"))

    def image_verdict(self, token: sqlite3.Row) -> tuple[str, str | None]:
        """('ok' | 'wrong' | 'unknown', the image the pod ran): the pod's reported image against the configured digest."""
        if token["image_verified_at"] and token["image_id"]:
            return "ok", str(token["image_id"])
        stored = self.store.version(str(token["cluster_id"]), int(token["config_version"]))
        image_id = token["image_id"]
        if not image_id and token["pod_uid"]:
            rows = self.db.query("SELECT image_id FROM cluster_pods WHERE cluster_id=? AND pod_uid=?", (token["cluster_id"], token["pod_uid"]))
            image_id = rows[0]["image_id"] if rows else None
        if not image_id and token["pod_name"]:
            image_id = self._pod_image_directly(token)
        if not image_id:
            return "unknown", None
        if image_digest_of(image_id) == stored.config.image_digest:
            with self.db.transaction() as connection:
                connection.execute("UPDATE pod_job_tokens SET image_id=?,image_verified_at=? WHERE job_id=? AND image_id IS NULL", (str(image_id)[:400], self._stamp(), token["job_id"]))
                connection.execute("UPDATE pod_job_tokens SET image_verified_at=? WHERE job_id=? AND image_verified_at IS NULL", (self._stamp(), token["job_id"]))
            return "ok", str(image_id)
        return "wrong", str(image_id)

    def _pod_image_directly(self, token: sqlite3.Row) -> str | None:
        """Ask the cluster for the pod's image when the watch has not delivered it yet (one bounded read; nothing is believed beyond the digest it names)."""
        def ask(api: KubernetesApi, namespace: str) -> str | None:
            status, pod = api.request("GET", f"/api/v1/namespaces/{namespace}/pods/{quote(str(token['pod_name']), safe='')}")
            if status != 200 or not isinstance(pod, Mapping):
                return None
            return next((item.get("imageID") for item in (pod.get("status") or {}).get("containerStatuses") or []
                         if isinstance(item, Mapping) and item.get("name") == CONTAINER_NAME and item.get("imageID")), None)
        try:
            return self.gateway(str(token["cluster_id"])).call(ask)
        except KubeError:
            return None

    # ---- removing a Job, and knowing it is gone
    def _ensure_gone(self, token: sqlite3.Row) -> bool:
        """Delete the Job (Background) and report whether it is gone: the Job answers 404 and no pod carries its label.  Anything else is 'not yet'.  (Called only for a step that
        ended without the pod finishing it: silent, stopped or withdrawn.)  Once the Job is confirmed gone no pod can present the step's certificate again, so it is revoked in the
        same transaction that records the Job gone; a pod that went silent is never presented again, so nothing else would end its certificate."""
        cluster_id, name = str(token["cluster_id"]), str(token["job_name"])
        if token["job_gone_at"]:
            return True               # (already seen gone: the cluster is not asked again)
        label = f"{LABEL_JOB}%3D{job_hash(str(token['job_id']))}"

        def act(api: KubernetesApi, namespace: str) -> bool:
            api.request("DELETE", f"/apis/batch/v1/namespaces/{namespace}/jobs/{name}", {"apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Background"})
            status, _ = api.request("GET", f"/apis/batch/v1/namespaces/{namespace}/jobs/{name}")
            if status != 404:
                return False
            status, answer = api.request("GET", f"/api/v1/namespaces/{namespace}/pods?labelSelector={label}")
            return status == 200 and isinstance(answer, Mapping) and not (answer.get("items") or [])

        try:
            gone = bool(self.gateway(cluster_id).call(act))
        except KubeError:
            return False
        with self.db.transaction() as connection:
            connection.execute("UPDATE pod_job_tokens SET job_deleted_at=? WHERE job_id=? AND job_deleted_at IS NULL", (self._stamp(), token["job_id"]))
            if gone:
                connection.execute("UPDATE pod_job_tokens SET job_gone_at=? WHERE job_id=? AND job_gone_at IS NULL", (self._stamp(), token["job_id"]))
                from . import folder_snapshot      # (R2-S4: the Job answers 404 and no pod carries its label, so a copy held in the pod's memory volume went with it)
                folder_snapshot.record_pod_deleted(self.db, connection, cluster_id, str(token["job_id"]))
                revoked = self.tokens.revoke_job_certificates(connection, str(token["job_id"])) if self.tokens is not None else 0
                if revoked:
                    self.db.audit(connection, actor="controller", event_type="POD_CERTIFICATE_REVOKED", reason="a step ended without its pod finishing it and its Job is gone, so the pod's job certificate was revoked",
                                  controller_version=__version__, policy_version="kubernetes-clusters", details={"job_id": token["job_id"], "cluster_id": cluster_id, "revoked": revoked},
                                  correlation={"machine_id": cluster_id, "dispatch_id": token["job_id"], "outcome_class": "SUCCEEDED"})
        return gone

    # ---- the MachineAdapter protocol
    def readiness(self, machine_id: str) -> tuple[ReadinessObservation, ...]:
        if not self.is_cluster(machine_id):
            return self.pull.readiness(machine_id)
        identity = self.store.identity(machine_id)
        standing = self.store.standing(machine_id)
        contact = identity["last_contact_at"]
        fresh = contact is not None and contact >= self._stamp(-CONTACT_FRESH_SECONDS)
        stamp = self._stamp()
        return (
            ReadinessObservation("REACHABILITY", "READY" if fresh else "NOT_READY", {"last_contact_at": contact, "checked_at": stamp, "source": "the controller's watch of the cluster"}),
            ReadinessObservation("RUNTIME_ADAPTER", "READY" if standing["ready"] else "NOT_READY", {"isolation": standing["isolation"], "reasons": standing["reasons"][:3]}),
            ReadinessObservation("REPOSITORY_ACCESS", "READY" if identity["state"] == "APPROVED" else "NOT_READY", {"delivery": "bundle"}),
            ReadinessObservation("CREDENTIAL", "READY", {"pods_hold": "no Kubernetes credential; no Secret is made"}),
        )

    def inspect(self, machine_id: str, *, runner_id: str, dispatch_id: str, _again: bool = True) -> InspectResult:
        if not self.is_cluster(machine_id):
            return self.pull.inspect(machine_id, runner_id=runner_id, dispatch_id=dispatch_id)
        job = self.pull._job(machine_id, runner_id, dispatch_id)
        token = None if job is None or self.tokens is None else self.tokens.row_for_job(dispatch_id)
        if job is None or token is None:
            return self.pull.inspect(machine_id, runner_id=runner_id, dispatch_id=dispatch_id)
        state = job["state"]
        # a step that finished: its result counts only if the cluster says the pod ran the configured image
        if state == "FINISHED" and job["manifest_digest"]:
            if token["state"] == "VOID":
                return self._after_stop(job, token, token["void_reason"] or "the result was refused")
            verdict, image = self.image_verdict(token)
            if verdict == "ok":
                return InspectResult(InspectState.EXITED, job["manifest_digest"])
            if verdict == "wrong":
                stored = self.store.version(str(token["cluster_id"]), int(token["config_version"]))
                reason = (f"the pod ran the image {image_digest_of(image) and 'sha256:' + str(image_digest_of(image))}, not the configured sha256:{stored.config.image_digest}, "
                          "so its result was refused")
                with self.db.transaction() as connection:
                    self.tokens.void(connection, dispatch_id, reason)
                    self.db.audit(connection, actor="controller", event_type="POD_IMAGE_REFUSED", reason=reason[:500], controller_version=__version__, policy_version="kubernetes-clusters",
                                  details={"job_id": dispatch_id, "image": str(image)[:300]}, correlation={"machine_id": machine_id, "dispatch_id": dispatch_id, "outcome_class": "DENIED"})
                return self._after_stop(job, self.tokens.row_for_job(dispatch_id), reason)
            if job["finished_at"] and job["finished_at"] <= self._stamp(-IMAGE_UNKNOWN_SECONDS):
                reason = (f"the cluster did not say which image the pod ran within {IMAGE_UNKNOWN_SECONDS // 60} minutes of its finishing, so its result was refused "
                          "(the controller accepts a result only from a pod it has seen run the configured image)")
                with self.db.transaction() as connection:
                    self.tokens.void(connection, dispatch_id, reason)
                    self.db.audit(connection, actor="controller", event_type="POD_IMAGE_REFUSED", reason=reason[:500], controller_version=__version__, policy_version="kubernetes-clusters",
                                  details={"job_id": dispatch_id, "image": "not reported"}, correlation={"machine_id": machine_id, "dispatch_id": dispatch_id, "outcome_class": "DENIED"})
                return self._after_stop(job, self.tokens.row_for_job(dispatch_id), reason)
            return InspectResult(InspectState.UNKNOWN)
        if state in ("STOPPED", "WITHDRAWN") and job["stop_proof"]:
            return self._after_stop(job, token, str(job["stop_proof"]))
        if state == "OFFERED":
            return self._inspect_offered(job, token, machine_id, runner_id, dispatch_id, _again)
        if state in ("GRANTED", "ACCEPTED"):
            return self._inspect_running(job, token, machine_id, runner_id, dispatch_id)
        return self.pull.inspect(machine_id, runner_id=runner_id, dispatch_id=dispatch_id)

    def _after_stop(self, job: sqlite3.Row, token: sqlite3.Row | None, proof: str) -> InspectResult:
        """The step is over; it is ABSENT only once the Job and its pods are confirmed gone."""
        if token is None or self._ensure_gone(token):
            return InspectResult(InspectState.ABSENT, None, (" ".join(proof.split())[:380] + " The Job and its pods are gone.").strip())
        return InspectResult(InspectState.UNKNOWN)

    def _cluster_words(self, cluster_id: str, name: str, window: int, *, sandbox: bool = False) -> str:
        """Why a pod that should have started has not, in the cluster's words, labelled as such."""
        pods = self.db.query("SELECT phase,reason,message FROM cluster_pods WHERE cluster_id=? AND job_name=? ORDER BY observed_at DESC LIMIT 1", (cluster_id, name))
        events = self.db.query("SELECT reason,message FROM cluster_events WHERE cluster_id=? AND job_name=? AND event_type='Warning' ORDER BY observed_at DESC LIMIT 1", (cluster_id, name))
        if sandbox:
            cause = node_setup_cause([row["message"] for row in [*pods, *events]])
            if cause:
                return cause
        if pods and pods[0]["reason"] == "Unschedulable":
            return f"no node could run the pod in {window // 60} minutes (the cluster said: {pods[0]['message'] or 'unschedulable'})"
        if pods and pods[0]["reason"] in ("ImagePullBackOff", "ErrImagePull", "InvalidImageName"):
            return f"the pod could not pull its image (the cluster said: {pods[0]['reason']}: {pods[0]['message'] or 'no detail'})"
        if pods and pods[0]["phase"] == "Pending":
            return f"the pod stayed Pending for {window // 60} minutes" + (f" (the cluster said: {pods[0]['reason']}: {pods[0]['message']})" if pods[0]["reason"] else "")
        if not pods and events:
            return f"the cluster did not make the pod (the cluster said: {events[0]['reason']}: {events[0]['message'] or 'no detail'})"
        return f"the pod did not start and report in within {window // 60} minutes"

    def _inspect_offered(self, job: sqlite3.Row, token: sqlite3.Row, machine_id: str, runner_id: str, dispatch_id: str, again: bool) -> InspectResult:
        stored = self.store.version(machine_id, int(token["config_version"]))
        window = stored.config.start_window_seconds
        name = str(token["job_name"])
        refusal = self.db.query("SELECT reason,message FROM cluster_events WHERE cluster_id=? AND job_name=? AND reason IN ('FailedCreate','FailedAdmission') ORDER BY observed_at DESC LIMIT 1", (machine_id, name))
        if refusal and ("exceeded quota" in (refusal[0]["message"] or "").lower() or "forbidden" in (refusal[0]["message"] or "").lower()):
            words = f"the cluster refused to make the pod (the cluster said: {refusal[0]['message']}). The step has not started."
            if self._withdraw(dispatch_id, words):
                return self._after_stop(job, self.tokens.row_for_job(dispatch_id), words)
        elif job["offered_at"] < self._stamp(-window):
            words = f"The step did not start: {self._cluster_words(machine_id, name, window, sandbox=stored.config.isolation == 'sandbox')}."
            if self._withdraw(dispatch_id, words):
                return self._after_stop(job, self.tokens.row_for_job(dispatch_id), words)
        else:
            return InspectResult(InspectState.RUNNING)       # the Job is made and the pod is on its way: not started, not lost
        # the pod redeemed in the same moment the step was being withdrawn: answer from what the record says now
        return self.inspect(machine_id, runner_id=runner_id, dispatch_id=dispatch_id, _again=False) if again else InspectResult(InspectState.UNKNOWN)

    def _inspect_running(self, job: sqlite3.Row, token: sqlite3.Row, machine_id: str, runner_id: str, dispatch_id: str) -> InspectResult:
        verdict, image = self.image_verdict(token)
        if verdict == "wrong":
            stored = self.store.version(machine_id, int(token["config_version"]))
            reason = f"the pod runs the image sha256:{image_digest_of(image)}, not the configured sha256:{stored.config.image_digest}, so the step was stopped"
            self.tokens.fail_step(dispatch_id, reason, event="POD_IMAGE_REFUSED")
            return self._after_stop(self.pull._job(machine_id, runner_id, dispatch_id), self.tokens.row_for_job(dispatch_id), reason)
        asked = self.db.query("SELECT command,issued_at FROM worker_job_commands WHERE job_id=? AND command IN ('cancel','interrupt') ORDER BY issued_at LIMIT 1", (dispatch_id,))
        if asked and asked[0]["issued_at"] <= self._stamp(-CANCEL_GRACE_SECONDS):
            # The pod was asked to stop through its heartbeat and has not finished doing so: the controller removes the Job itself.
            kind = str(asked[0]["command"])
            self._stop_row(dispatch_id, f"the pod did not stop within {CANCEL_GRACE_SECONDS} seconds of being asked to {kind}, so the controller removed it", kind)
            return self._after_stop(self.pull._job(machine_id, runner_id, dispatch_id), self.tokens.row_for_job(dispatch_id), "the Job was removed after the stop was asked for.")
        ended = self.db.query("SELECT phase,reason,message,exit_code,observed_at FROM cluster_pods WHERE cluster_id=? AND pod_uid=?", (machine_id, token["pod_uid"] or "")) if token["pod_uid"] else []
        if ended and ended[0]["phase"] in ("Failed", "Succeeded") and ended[0]["observed_at"] <= self._stamp(-POD_ENDED_SETTLE_SECONDS):
            said = ended[0]
            words = (f"the pod ended without finishing the step ({POD_CONTACT_WORDS}: phase {said['phase']}"
                     + (f", {said['reason']}" if said["reason"] else "") + (f", exit code {said['exit_code']}" if said["exit_code"] is not None else "") + ")")
            self._stop_row(dispatch_id, words, "failed")
            return self._after_stop(self.pull._job(machine_id, runner_id, dispatch_id), self.tokens.row_for_job(dispatch_id), words)
        gone = self.db.query("SELECT reason,message,observed_at FROM cluster_events WHERE cluster_id=? AND job_name=? AND reason IN ('DeadlineExceeded','Evicted','OOMKilling') "
                             "ORDER BY observed_at DESC LIMIT 1", (machine_id, token["job_name"]))
        if gone and gone[0]["observed_at"] <= self._stamp(-POD_ENDED_SETTLE_SECONDS):
            words = f"the pod was ended by the cluster ({POD_CONTACT_WORDS}: {gone[0]['reason']}" + (f": {gone[0]['message']}" if gone[0]["message"] else "") + ")"
            self._stop_row(dispatch_id, words, "failed")
            return self._after_stop(self.pull._job(machine_id, runner_id, dispatch_id), self.tokens.row_for_job(dispatch_id), words)
        if job["lease_expires_at"] and job["lease_expires_at"] > self._stamp():
            return InspectResult(InspectState.RUNNING)
        return InspectResult(InspectState.UNKNOWN)

    def _stop_row(self, job_id: str, proof: str, kind: str) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='STOPPED',stopped_at=?,stop_proof=?,stop_kind=? WHERE job_id=? AND state IN ('GRANTED','ACCEPTED')",
                               (self._stamp(), redact_text(" ".join(proof.split()))[:480], kind if kind in ("cancel", "interrupt", "failed") else "failed", job_id))
            if self.tokens is not None:
                self.tokens.revoke_job_certificates(connection, job_id)

    def request_stop(self, machine_id: str, *, runner_id: str, dispatch_id: str, kind: str = "cancel") -> bool:
        return self.pull.request_stop(machine_id, runner_id=runner_id, dispatch_id=dispatch_id, kind=kind)

    def describe_result(self, machine_id: str, *, runner_id: str, dispatch_id: str) -> Any:
        if self.is_cluster(machine_id) and self.tokens is not None:
            token = self.tokens.row_for_job(dispatch_id)
            if token is not None and token["state"] == "VOID":
                return None            # a result whose image was refused (or whose credential was misused) is never described, so it is never fetched
        return self.pull.describe_result(machine_id, runner_id=runner_id, dispatch_id=dispatch_id)

    # ---- what a person is shown
    def cluster_view(self, attempt_id: str) -> dict[str, Any] | None:
        """What the cluster says about the pod of one attempt (for the activity panel): untrusted, bounded, redacted."""
        rows = self.db.query("SELECT j.job_id,j.machine_id,j.isolation,t.job_name,t.pod_uid,t.image_id,t.config_version FROM worker_jobs j JOIN pod_job_tokens t ON t.job_id=j.job_id WHERE j.attempt_id=?", (attempt_id,))
        return None if not rows else cluster_view_of(self.db, rows[0])


def pod_spec_problem(observed: Mapping[str, Any], expected: Mapping[str, Any]) -> str | None:
    """Plain words when the pod's specification differs, in what matters for trust, from the one the controller asked for; ``None`` when it is the same.  Only the settings the controller
    chose are compared (what a cluster adds on its own - tolerations, a service account name, defaults - is not a difference)."""
    containers = observed.get("containers") or []
    if len(containers) != 1 or not isinstance(containers[0], Mapping) or containers[0].get("name") != CONTAINER_NAME:
        return "the pod has containers the controller did not ask for"
    if observed.get("initContainers") or observed.get("ephemeralContainers"):
        return "the pod has an extra container (an init or injected container) the controller did not ask for"
    wanted, have = expected["containers"][0], containers[0]
    if image_digest_of(str(have.get("image") or "")) != image_digest_of(str(wanted.get("image") or "")):
        return "the pod's container does not use the image the controller asked for"
    for key in ("command", "args"):
        if have.get(key) != wanted.get(key):
            return f"the pod's container {key} are not what the controller asked for"
    context, asked = have.get("securityContext") or {}, wanted.get("securityContext") or {}
    for key, value in asked.items():
        if context.get(key) != value:
            return f"the pod's security setting {key} is not what the controller asked for"
    for key, value in context.items():
        if key not in asked and (key, value) != ("procMount", "Default"):      # (the API server fills in procMount Default where none was asked for; nothing else is added)
            return f"the pod's security setting {key} was not asked for by the controller"
    pod_context = observed.get("securityContext") or {}
    for key, value in (expected.get("securityContext") or {}).items():
        if pod_context.get(key) != value:
            return f"the pod's security setting pod {key} is not what the controller asked for"
    for key in ("hostNetwork", "hostPID", "hostIPC", "shareProcessNamespace", "automountServiceAccountToken"):
        if bool(observed.get(key, False)) != bool(expected.get(key, False)):
            return f"the pod's setting {key} is not what the controller asked for"
    if "hostUsers" in expected and observed.get("hostUsers") != expected["hostUsers"]:
        return "the pod's setting hostUsers is not what the controller asked for"
    return None


def node_setup_cause(messages: Sequence[Any]) -> str:
    """The cause for a sandbox pod a node would not start because it lacks the check profile or will not give the pod an unmasked /proc; empty for anything else.
    The cluster's text only picks this sentence and is quoted, never acted on."""
    from .setup_kubernetes_nodes import KIND_NODE_PROFILE_STEP, KUBERNETES_COMMAND, NODE_PROFILE_STEP     # (read only on this path: the setup modules are large)
    profile_file = SANDBOX_PROFILE.rsplit("/", 1)[-1]
    for message in messages:
        text = str(message or "")
        lower = text.lower()
        if ("seccomp" in lower and profile_file in text) or "procmount" in lower or "unmasked" in lower or "sysfs" in lower:
            return (f"a node could not start the pod with the check profile and an unmasked /proc (the cluster said: {clean_text(text, 200)}). "
                    f"Run `{KUBERNETES_COMMAND}` again: its step {NODE_PROFILE_STEP!r} ({KIND_NODE_PROFILE_STEP!r} on kind) puts the profile on every node, "
                    "and on kind also remounts a read-only /sys. Then retry the step")
    return ""


def _configured_isolation(database: Any, cluster_id: str, row: Mapping[str, Any]) -> str | None:
    """The isolation the cluster's configuration (the version this step's Job was made from) asks for, for a step whose pod has not reported yet (pending, unschedulable, refused)."""
    try:
        version = row["config_version"]
    except (KeyError, IndexError):
        version = None
    found = database.query("SELECT json_extract(config_json,'$.isolation') isolation FROM cluster_configs WHERE cluster_id=? AND version=?", (cluster_id, version)) if version is not None else []
    return str(found[0]["isolation"]) if found and found[0]["isolation"] else None


def cluster_view_of(database: Any, row: Mapping[str, Any]) -> dict[str, Any]:
    """The cluster's own account of a step's pod, from the evidence rows the watch wrote.  Every field is the cluster's word and is labelled so."""
    cluster_id, job_name_value = str(row["machine_id"]), str(row["job_name"])
    isolation = row["isolation"] or _configured_isolation(database, cluster_id, row)
    pod = database.query("SELECT pod_name,phase,reason,message,exit_code,image_id,log_tail,observed_at FROM cluster_pods WHERE cluster_id=? AND job_name=? ORDER BY observed_at DESC LIMIT 1",
                         (cluster_id, job_name_value))
    events = database.query("SELECT event_type,reason,message,count,last_seen FROM cluster_events WHERE cluster_id=? AND job_name=? ORDER BY observed_at DESC, rowid DESC LIMIT 8", (cluster_id, job_name_value))
    return {
        "source": POD_CONTACT_WORDS, "untrusted": True, "cluster_id": cluster_id, "isolation": isolation, "lower_trust": isolation == "pod-only",
        "lower_trust_words": "lower trust: no user namespace" if isolation == "pod-only" else None,
        "pod": None if not pod else {"name": pod[0]["pod_name"], "phase": pod[0]["phase"], "reason": pod[0]["reason"], "message": pod[0]["message"], "exit_code": pod[0]["exit_code"],
                                      "image_id": pod[0]["image_id"], "observed_at": pod[0]["observed_at"]},
        "events": [dict(item) for item in events], "log_tail": None if not pod else pod[0]["log_tail"],
    }


def build_machine_adapter(controller: Any, *, api_factory: Callable[[ClusterConfig, str], KubernetesApi] | None = None, keys: Callable[[], Any] | None = None,
                          clock: Callable[[], datetime] | None = None) -> KubeAdapter:
    """The adapter a controller installs: the pull adapter, with Kubernetes clusters routed to pods.  With no cluster added it behaves exactly as the pull adapter alone."""
    from pathlib import Path
    from .documents import Documents
    from .project_cache import ProjectCache
    from .settings_store import SettingsStore
    if getattr(controller, "project_cache", None) is None:      # (FC-PX-11: one ProjectCache for the controller's pull adapter and its worker service)
        authority = controller.enrollment.authority
        controller.project_cache = ProjectCache(controller.db, controller.settings.runtime_dir, authority_fingerprint=lambda: authority.fingerprint() if authority.exists() else None,
                                                cap_source=lambda: SettingsStore(controller.db).current().project_cache_cap_bytes)      # (PX-11 W3: read at use, not frozen)
    from .skill_store import SkillStore
    from .worker_service import WorkerService

    def skill_features(machine_id: str, job_id: str | None = None) -> frozenset[str]:
        # RC-S1: a managed approval and the machine's own accepted report, both, through the one place that judges features.  RC-F1: ``folders`` too; each grant's own
        # remote-use consent is judged by the dispatcher before a folder is copied.
        return WorkerService(controller.db, controller.enrollment, controller.settings.runtime_dir).usable_features(machine_id, {"skills", "folders"}, job_id)

    pull = PullAdapter(controller.db, controller.settings.runtime_dir, git=controller.git, registry=controller.registry,
                       documents=lambda: Documents(controller.db, lambda: controller.settings), project_cache=controller.project_cache,
                       skills=lambda: SkillStore(controller.settings.runtime_dir), features=skill_features)

    def key_store() -> Any:
        from .key_service import KeyService
        return KeyService(controller.db, state_dir=Path(controller.settings.database).parent).store

    # Stage 18c: the router chain is Kubernetes -> SSH -> pull; a machine that is neither a cluster nor an SSH machine reaches the pull adapter untouched.
    from .ssh_adapter import SshAdapter
    ssh = SshAdapter(pull, store=controller.ssh_machines, clock=clock)
    return KubeAdapter(ssh, store=controller.clusters, keys=keys or key_store, api_factory=api_factory, authority=controller.enrollment.authority, clock=clock)


def cluster_view_for_attempt(database: Any, attempt_id: str) -> dict[str, Any] | None:
    """What the cluster says about the pod of an attempt, for the activity panel (``None`` when the attempt did not run in a cluster)."""
    rows = database.query("SELECT j.job_id,j.machine_id,j.isolation,t.job_name,t.pod_uid,t.image_id,t.config_version FROM worker_jobs j JOIN pod_job_tokens t ON t.job_id=j.job_id WHERE j.attempt_id=?", (attempt_id,))
    return None if not rows else cluster_view_of(database, rows[0])
