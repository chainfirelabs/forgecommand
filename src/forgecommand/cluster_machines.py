"""The controller's side of Kubernetes clusters (Stage 18b): adding and changing them, checking them, and keeping them honest.

A mixin of ``Controller``.  A cluster is a machine, so approving, refusing, revoking and abandoning it are the machine decisions that already exist (``worker_machines``); this module
adds what only a cluster has: its stored configuration, its check, its re-test after a change, and the plain reading of where it stands.

Nothing here contacts a cluster except ``cluster_check`` (a person asked) and the maintenance pass (launching the test job's pod, removing the Jobs of ended steps).  A cluster's words
are evidence; the maintenance pass is the only thing that turns evidence into a change.
"""
from __future__ import annotations

import json
from typing import Any

from . import remote_identity
from .cluster_check import ClusterChecker
from .database import utc_now
from .enrollment import EnrollmentError
from .kube_adapter import KubeAdapter, build_machine_adapter
from .kube_cluster import ClusterError, ClusterStore, describe_cluster
from .kube_config import image_digest_of, load_config_text
from .kube_pod_spec import build_network_policy, build_rbac, policy_name, policy_spec_digest
from .machine_test import MachineTest, MachineTestError


class ClusterMachineMixin:
    _cluster_store: ClusterStore | None = None

    @property
    def clusters(self) -> ClusterStore:
        if self._cluster_store is None:
            self._cluster_store = ClusterStore(self.db)
        return self._cluster_store

    def _kube_adapter(self) -> KubeAdapter:
        """The Kubernetes adapter of this controller (installed by ``serve``; a command run from a terminal builds its own)."""
        adapter = self.machine_adapter
        if not isinstance(adapter, KubeAdapter):
            adapter = build_machine_adapter(self)
            self.machine_adapter = adapter
        return adapter

    # ---- adding and changing (an administrator, at the workstation)
    def cluster_add(self, cluster_id: str, config_text: str, *, actor: str, reason: str) -> dict[str, Any]:
        config = load_config_text(config_text)
        added = self.clusters.add(cluster_id, config, actor=actor, reason=reason)
        added["next"] = [f"forgecommand cluster rbac --print --cluster-id {cluster_id}", f"forgecommand cluster policy --print --cluster-id {cluster_id}",
                         f"forgecommand cluster check --cluster-id {cluster_id}"]
        return added

    def cluster_change(self, cluster_id: str, config_text: str, *, actor: str, reason: str) -> dict[str, Any]:
        config = load_config_text(config_text)
        changed = self.clusters.change(cluster_id, config, actor=actor, reason=reason)
        if changed["changed"]:
            changed["next"] = [f"forgecommand cluster check --cluster-id {cluster_id}"]
            changed["words"] = ("The cluster takes no new steps until this version has been checked and has passed its test job again. Steps already running keep running.")
        return changed

    def cluster_check(self, cluster_id: str, *, actor: str) -> dict[str, Any]:
        return ClusterChecker(self.clusters, self._kube_adapter()).run(cluster_id, actor=actor)

    def cluster_show(self, cluster_id: str | None = None) -> dict[str, Any]:
        if cluster_id is None:
            return {"clusters": [self._cluster_summary(item) for item in self.clusters.ids()]}
        return self._cluster_summary(cluster_id, detail=True)

    def _cluster_summary(self, cluster_id: str, *, detail: bool = False) -> dict[str, Any]:
        return describe_cluster(self.db, self.clusters, cluster_id, detail=detail)

    def cluster_policy(self, cluster_id: str) -> dict[str, Any]:
        stored = self.clusters.current(cluster_id)
        return build_network_policy(stored.config, cluster_id)

    def cluster_rbac(self, cluster_id: str, *, subject: str, subject_kind: str = "ServiceAccount", subject_namespace: str | None = None) -> list[dict[str, Any]]:
        stored = self.clusters.current(cluster_id)
        return build_rbac(stored.config.namespace, subject, subject_kind=subject_kind, subject_namespace=subject_namespace)

    # ---- approving (the machine decision, with what only a cluster needs)
    def _cluster_approval_extra(self, machine_id: str, *, admin: bool, trust_zone: str) -> dict[str, Any]:
        """Before a cluster's approval is recorded: its newest configuration must have passed its check.  Returns what the approval records about the cluster."""
        stored = self.clusters.current(machine_id)
        check = self.clusters.latest(machine_id, "CHECK", stored.version)
        if check is None or check["outcome"] != "PASSED":
            raise EnrollmentError(f"Cluster {machine_id} has not passed its check for configuration version {stored.version}. Check it first (forgecommand cluster check --cluster-id {machine_id}), "
                                  "then approve it. Nothing was recorded.")
        return {"kind": "KUBERNETES", "isolation": stored.config.isolation, "config_version": stored.version, "config_digest": stored.digest}

    def _record_cluster_test(self, machine_id: str, job_id: str | None, outcome: str, verdict: dict[str, Any]) -> None:
        """The test job of a cluster, judged: recorded for the configuration version the job's pod was made from."""
        if not job_id:
            return
        token = self.db.query("SELECT config_version FROM pod_job_tokens WHERE job_id=?", (job_id,))
        if not token:
            return
        if self.db.query("SELECT 1 FROM cluster_checks WHERE job_id=? AND kind='TEST'", (job_id,)):
            return
        stored = self.clusters.version(machine_id, int(token[0]["config_version"]))
        if outcome == "PASSED":      # FC-43g2: a passed re-test makes the identity the machine showed its new baseline (recording the same job again changes nothing)
            with self.db.transaction() as connection:
                remote_identity.record_baseline(connection, self.settings, machine_id=machine_id, job_id=job_id, at=utc_now())
        self.clusters.record_check(machine_id, stored, "TEST", outcome, {"checks": verdict.get("checks", [])[:12], "summary": verdict.get("summary")}, job_id=job_id)

    # ---- the maintenance pass for clusters
    def reconcile_clusters(self) -> dict[str, list[str]]:
        """Launch the pods of offered test jobs, remove the Jobs of ended steps, and re-test a cluster whose new configuration version has passed its check."""
        outcome: dict[str, list[str]] = {"launched": [], "removed": [], "retests": [], "judged": [], "policy_problems": []}
        if not self.clusters.ids():
            return outcome
        adapter = self._kube_adapter()
        outcome["launched"] = adapter.launch_offered_tests()
        outcome["removed"] = adapter.reap()
        outcome["policy_problems"] = adapter.verify_policies()
        for row in self.db.query("SELECT machine_id FROM machine_identities WHERE kind='KUBERNETES' AND state='APPROVED'"):
            try:       # what the policy comparison found takes effect at once: a mismatch withdraws the cluster's capabilities, putting it right brings them back
                dispatchable = self.db.query("SELECT 1 FROM worker_capabilities WHERE machine_id=? AND dispatchable=1 LIMIT 1", (row["machine_id"],))
                if self.clusters.standing(row["machine_id"])["ready"] != bool(dispatchable):
                    self._refresh_machine_capabilities(row["machine_id"], force=True)
            except Exception as exc:  # noqa: BLE001
                self.record_row_fault("reconcile_clusters.capabilities", {"cluster_id": row["machine_id"]}, exc)
        for cluster_id in self.clusters.ids():
            try:
                self._advance_cluster_retest(cluster_id, outcome)
            except Exception as exc:  # noqa: BLE001
                self.record_row_fault("reconcile_clusters.retest", {"cluster_id": cluster_id}, exc)
        return outcome

    def _advance_cluster_retest(self, cluster_id: str, outcome: dict[str, list[str]]) -> None:
        identity = self.clusters.identity(cluster_id)
        if identity["state"] != "APPROVED":
            return
        stored = self.clusters.current(cluster_id)
        check = self.clusters.latest(cluster_id, "CHECK", stored.version)
        if check is None or check["outcome"] != "PASSED":
            return
        # a test job already made for this version and not yet judged: judge it when it is over
        pending = self.db.query(
            "SELECT j.* FROM worker_jobs j JOIN pod_job_tokens t ON t.job_id=j.job_id WHERE j.machine_id=? AND j.kind='MACHINE_TEST' AND t.config_version=? "
            "AND NOT EXISTS (SELECT 1 FROM cluster_checks c WHERE c.job_id=j.job_id AND c.kind='TEST') ORDER BY j.offered_at DESC LIMIT 1", (cluster_id, stored.version))
        if pending:
            self._judge_cluster_test(pending[0], outcome)
            return
        test = self.clusters.latest(cluster_id, "TEST", stored.version)
        if test is not None and (test["outcome"] == "PASSED" or test["check_id"] > check["check_id"]):
            return          # this version passed its test, or its test failed after the check that is in force (a person checks again to try again)
        try:
            job_id = MachineTest(self).begin(cluster_id)
        except MachineTestError as exc:
            self.record_row_fault("reconcile_clusters.retest_begin", {"cluster_id": cluster_id}, exc)
            return
        outcome["retests"].append(cluster_id)
        self._kube_adapter().launch_offered_tests()          # (with the checks of a step's launch: the network policy, the cluster's admission, room for one more pod)

    def cluster_test_image_refusal(self, job: Any) -> tuple[str, str] | None:
        """For a finished test job that ran in a pod: ('wait', words) while the cluster has not yet named the pod's image, ('refuse', words) when it names another one, else ``None``.
        (The image digest is verified for every step and for every test job; a worker's test job has no pod and returns ``None``.)"""
        if not self.clusters.is_cluster(str(job["machine_id"])):
            return None
        adapter = self._kube_adapter()
        token = adapter.tokens.row_for_job(str(job["job_id"])) if adapter.tokens is not None else None
        if token is None:
            return None
        verdict, image = adapter.image_verdict(token)
        if verdict == "ok":
            return None
        stored = self.clusters.version(str(job["machine_id"]), int(token["config_version"]))
        if verdict == "wrong":
            return "refuse", f"the pod ran the image {('sha256:' + str(image_digest_of(image))) if image_digest_of(image) else 'with no digest'}, not the configured sha256:{stored.config.image_digest}"
        return "wait", "the cluster has not yet named the image the pod ran"

    def _cluster_offer_patience(self, machine_id: str) -> int | None:
        """A cluster test job's pod has the time the cluster's configuration gives a pod to start (plus a minute), not the half hour a worker has to ask for work."""
        if not self.clusters.is_cluster(machine_id):
            return None
        return self.clusters.current(machine_id).config.start_window_seconds + 60

    def _cluster_never_started(self, machine_id: str, job: Any) -> str:
        adapter = self._kube_adapter()
        token = adapter.tokens.row_for_job(str(job["job_id"])) if adapter.tokens is not None else None
        window = self.clusters.current(machine_id).config.start_window_seconds
        if token is None:
            refused = adapter._refused.get(machine_id)
            return "the cluster's pod for the test job was never made" + (f" ({refused[1][:300]})" if refused else "")
        return "the test job's pod did not start: " + adapter._cluster_words(machine_id, str(token["job_name"]), window)

    def _judge_cluster_test(self, job: Any, outcome: dict[str, list[str]]) -> None:
        cluster_id = str(job["machine_id"])
        state = job["state"]
        if state == "FINISHED":
            refusal = self.cluster_test_image_refusal(job)
            if refusal is not None:
                if refusal[0] == "wait" and job["finished_at"] > self._cluster_cutoff(300):
                    return           # the cluster has not named the pod's image yet; asked again at the next pass
                words = refusal[1] if refusal[0] == "refuse" else "the cluster never named the image the pod ran, so the test job is not trusted"
                self._record_cluster_test(cluster_id, str(job["job_id"]), "FAILED", {"checks": [{"name": "image", "ok": False, "detail": words}], "summary": words})
                outcome["judged"].append(cluster_id)
                return
            verdict = MachineTest(self).judge(job)
            self._record_cluster_test(cluster_id, str(job["job_id"]), "PASSED" if verdict["passed"] else "FAILED", {**verdict, "summary": "passed" if verdict["passed"] else "did not pass"})
            outcome["judged"].append(cluster_id)
        elif state in ("STOPPED", "SILENT", "WITHDRAWN"):
            self._record_cluster_test(cluster_id, str(job["job_id"]), "FAILED", {"checks": [{"name": "test job finished", "ok": False, "detail": job["stop_proof"] or "the test job ended without a result"}],
                                                                                  "summary": job["stop_proof"] or "the test job ended without a result"})
            outcome["judged"].append(cluster_id)
        elif state == "OFFERED" and job["offered_at"] < self._cluster_cutoff(1800):
            with self.db.transaction() as connection:
                connection.execute("UPDATE worker_jobs SET state='WITHDRAWN',stopped_at=?,stop_proof=?,stop_kind='never-accepted' WHERE job_id=? AND state='OFFERED'",
                                   (self._cluster_cutoff(0), "the test job was withdrawn because no pod took it", job["job_id"]))

    @staticmethod
    def _cluster_cutoff(seconds: int) -> str:
        from datetime import UTC, datetime, timedelta
        return (datetime.now(UTC) - timedelta(seconds=seconds)).isoformat(timespec="seconds")
