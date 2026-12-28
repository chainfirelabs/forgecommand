"""``forgecommand cluster check``: what the controller proves about a cluster before it is approved or used again (Stage 18b, D-021, D-045).

Four things, each in plain words with the command that fixes it:

1. **Permissions.**  The account the controller uses can do exactly what it needs in the namespace (create, get, list, watch and delete Jobs; get, list and watch pods; read their logs;
   list and watch events; read network policies), asked of the cluster with a SelfSubjectAccessReview.
2. **The network policy.**  The cluster has the policy this configuration needs, with exactly its effect, and no other policy that selects the worker pods allows any egress.
3. **A probe pod.**  The same pod a step runs in, with no credential, is started in the namespace; it shows that the controller's listener is reachable and is the controller it was told to
   trust, that the model servers answer, and that the cluster's API, the name servers and the canary addresses are all unreachable.  Policies that a cluster's network plugin ignores fail here.
4. **The image.**  The probe pod ran the pinned image (the cluster reports the image it actually pulled; a different digest fails the check).

The result is recorded as evidence for the configuration version that was checked; a new version has to be checked again.
"""
from __future__ import annotations

import json
import secrets
import time
from datetime import UTC, datetime
from typing import Any, Callable, Mapping

from .errors import ConductorError
from .kube_adapter import KubeAdapter
from .kube_api import KubeError, KubernetesApi, status_message
from .kube_cluster import ClusterStore, StoredConfig, clean_text, permission_gaps
from .kube_config import image_digest_of
from .kube_pod_spec import LABEL_JOB, PROBE_RESULT_MARKER, build_probe_job, job_hash, policy_name
from .worker_protocol import ACCEPT_WINDOW_SECONDS

PROBE_SECONDS = 240
PROBE_POLL_SECONDS = 2.0


def _finding(name: str, ok: bool, words: str, fix: str | None = None) -> dict[str, Any]:
    return {"name": name, "ok": bool(ok), "words": words, "fix": None if ok else fix}


class ClusterChecker:
    def __init__(self, store: ClusterStore, adapter: KubeAdapter, *, sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic) -> None:
        self.store, self.adapter = store, adapter
        self._sleep, self._clock = sleep, clock

    def run(self, cluster_id: str, *, actor: str) -> dict[str, Any]:
        stored = self.store.current(cluster_id)
        busy = self.adapter.capacity_words(cluster_id)
        if busy is not None:       # the probe pod counts against the cluster's limit like a step's pod; a check that waits records nothing, so it never makes a working cluster look broken
            raise ConductorError(busy.replace("The controller starts the next one when there is room.", "The check runs a pod of its own, so it waits for room.") + " Nothing was checked or recorded; try again when a step has finished.")
        findings: list[dict[str, Any]] = []
        gateway = self.adapter.gateway(cluster_id)
        gateway.recovered()
        try:
            missing = gateway.call(lambda api, namespace: permission_gaps(api, namespace))
        except KubeError as exc:
            findings.append(_finding("The cluster can be reached", False, f"The cluster could not be asked ({clean_text(exc, 200)}).",
                                     "Check the address, the authority certificate and the token in the cluster's configuration (forgecommand cluster show), then check again."))
            return self._finish(cluster_id, stored, findings, actor, probe=None)
        findings.append(_finding("The cluster can be reached", True, "The cluster answered."))
        findings.append(_finding(
            "Permissions", not missing, "The controller's account may do everything it needs in the namespace." if not missing else
            "The controller's account may not: " + ", ".join(missing) + ".", f"Print what it needs with `forgecommand cluster rbac --print --cluster-id {cluster_id}`, have the cluster's operator apply it, then check again."))
        problem = self.adapter.policy_problem(cluster_id, stored)
        findings.append(_finding("Network policy", problem is None, f"The cluster has the network policy {policy_name(cluster_id)} and nothing else widens it." if problem is None else problem,
                                 f"Print it with `forgecommand cluster policy --print --cluster-id {cluster_id}`, have the cluster's operator apply it, then check again."))
        probe = None
        if not missing and problem is None:
            probe = self._probe(cluster_id, stored)
            findings.extend(self._judge_probe(stored, probe))
        else:
            findings.append(_finding("Probe pod", False, "Not run, because the permissions or the network policy above are not in order.", "Fix those first; the probe pod proves the policy works."))
        return self._finish(cluster_id, stored, findings, actor, probe=probe)

    def _finish(self, cluster_id: str, stored: StoredConfig, findings: list[dict[str, Any]], actor: str, *, probe: Mapping[str, Any] | None) -> dict[str, Any]:
        passed = all(item["ok"] for item in findings)
        if probe is not None and isinstance(probe.get("result"), Mapping):
            reached = {str(item.get("name")): bool(item.get("reachable")) for item in probe["result"].get("models") or [] if isinstance(item, Mapping)}
            verified = {str(item.get("name")): item.get("verified") is True for item in probe["result"].get("models") or [] if isinstance(item, Mapping)}
            self.store.set_endpoint_health(cluster_id, stored.config, {item.name: reached.get(item.name, False) and (not item.tls or verified.get(item.name, False)) for item in stored.config.endpoints})
        check_id = self.store.record_check(cluster_id, stored, "CHECK", "PASSED" if passed else "FAILED", {"findings": findings, "probe": None if probe is None else {k: v for k, v in probe.items() if k != "log"}},
                                           actor=actor)
        if passed:
            self.store.touch(cluster_id)
        standing = self.store.standing(cluster_id)
        next_step = ([f"forgecommand machine approve --machine-id {cluster_id} --trust-zone {'untrusted' if stored.config.isolation == 'pod-only' else 'restricted'} --repository REPOSITORY --concurrency 1 --actor {'admin' if stored.config.isolation == 'pod-only' else 'operator'} --reason 'new cluster'"]
                     if passed and standing["isolation"] and self.store.identity(cluster_id)["state"] == "QUARANTINED" else [])
        return {"cluster_id": cluster_id, "version": stored.version, "config_digest": stored.digest, "passed": passed, "check_id": check_id, "findings": findings, "standing": standing, "next": next_step}

    # ---- the probe pod
    def _probe(self, cluster_id: str, stored: StoredConfig) -> dict[str, Any]:
        gateway = self.adapter.gateway(cluster_id)
        nonce = secrets.token_hex(8)
        manifest = build_probe_job(stored.config, cluster_id, nonce, fingerprint=self.adapter._fingerprint())
        name = manifest["metadata"]["name"]
        probe_id = manifest["metadata"]["annotations"]["forgecommand-job-id"]
        label = f"{LABEL_JOB}%3D{job_hash(probe_id)}"
        outcome: dict[str, Any] = {"job": name, "created": False, "finished": False, "result": None, "error": None, "image_id": None}
        try:
            status, answer = gateway.call(lambda api, namespace: api.request("POST", f"/apis/batch/v1/namespaces/{namespace}/jobs", manifest, expect=(403, 409, 422)))
            if status not in (200, 201):
                outcome["error"] = KubeAdapter.refusal_words(status, answer)
                return outcome
            outcome["created"] = True
            deadline = self._clock() + PROBE_SECONDS
            while self._clock() < deadline:
                status, job = gateway.call(lambda api, namespace: api.request("GET", f"/apis/batch/v1/namespaces/{namespace}/jobs/{name}"))
                conditions = {item.get("type"): item for item in ((job or {}).get("status") or {}).get("conditions") or [] if isinstance(item, Mapping) and item.get("status") == "True"} if isinstance(job, Mapping) else {}
                if "Complete" in conditions or "Failed" in conditions:
                    outcome["finished"], outcome["job_failed"] = True, "Failed" in conditions
                    break
                self._sleep(PROBE_POLL_SECONDS)
            status, pods = gateway.call(lambda api, namespace: api.request("GET", f"/api/v1/namespaces/{namespace}/pods?labelSelector={label}"))
            items = pods.get("items") if isinstance(pods, Mapping) else None
            if items:
                pod = items[0]
                outcome["image_id"] = next((item.get("imageID") for item in (pod.get("status") or {}).get("containerStatuses") or [] if isinstance(item, Mapping) and item.get("imageID")), None)
                outcome["phase"] = (pod.get("status") or {}).get("phase")
                if outcome["finished"]:
                    text = gateway.call(lambda api, namespace: api.request_text(f"/api/v1/namespaces/{namespace}/pods/{pod['metadata']['name']}/log?limitBytes=65536"))
                    outcome["result"] = self._parse(text)
            if not outcome["finished"]:
                outcome["error"] = "The probe pod did not finish in time"
                reasons = self.store.db.query("SELECT reason,message FROM cluster_pods WHERE cluster_id=? AND job_name=? ORDER BY observed_at DESC LIMIT 1", (cluster_id, name))
                if reasons and reasons[0]["reason"]:
                    outcome["error"] += f" (the cluster said: {reasons[0]['reason']}: {reasons[0]['message'] or 'no detail'})"
        except KubeError as exc:
            outcome["error"] = f"The cluster could not be asked about the probe pod ({clean_text(exc, 200)})"
        finally:
            self._remove(gateway, name, label)
        return outcome

    @staticmethod
    def _parse(text: str) -> dict[str, Any] | None:
        lines = [line for line in text.splitlines() if line.startswith(PROBE_RESULT_MARKER)]
        if len(lines) != 1:
            return None
        try:
            value = json.loads(lines[0][len(PROBE_RESULT_MARKER):])
        except json.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None

    def _remove(self, gateway: Any, name: str, label: str) -> None:
        def act(api: KubernetesApi, namespace: str) -> None:
            api.request("DELETE", f"/apis/batch/v1/namespaces/{namespace}/jobs/{name}", {"apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Background"})
        try:
            gateway.call(act)
        except KubeError:
            pass    # (the Job's own time to live removes it)

    def _judge_probe(self, stored: StoredConfig, probe: Mapping[str, Any]) -> list[dict[str, Any]]:
        result = probe.get("result")
        if not probe.get("created") or not isinstance(result, Mapping):
            words = probe.get("error") or ("The probe pod finished but its result could not be read." if probe.get("finished") else "The probe pod did not report.")
            return [_finding("Probe pod", False, clean_text(words, 300), "Look at the pod with `kubectl logs` in the namespace (label forgecommand-role=probe), fix what it shows, then check again.")]
        out = [_finding("Probe pod", True, "The probe pod ran and reported.")]
        shown = image_digest_of(probe.get("image_id"))
        out.append(_finding("Image", shown == stored.config.image_digest, f"The probe pod ran the configured image (sha256:{stored.config.image_digest[:12]}…)." if shown == stored.config.image_digest else
                            f"The probe pod ran {('sha256:' + shown[:12] + '…') if shown else 'an image the cluster did not name'}, not the configured sha256:{stored.config.image_digest[:12]}….",
                            "Check the image reference in the cluster's configuration, and the cluster's registry settings."))
        listener = result.get("listener") if isinstance(result.get("listener"), Mapping) else {}
        out.append(_finding("The controller's listener", bool(listener.get("reachable")) and bool(listener.get("fingerprint_matches")),
                            "The probe pod reached the controller's worker listener and it presented the authority the pod was told to trust." if listener.get("reachable") and listener.get("fingerprint_matches")
                            else "The probe pod could not reach the controller's worker listener" + (", or it is not the controller the pod was told to trust" if listener.get("reachable") else "") + ".",
                            "Start the controller with its worker listener (serve --worker-listen ...), and check the address, port and name in the cluster's configuration and in the network policy."))
        cut_off = result.get("cut_off") is True and not result.get("still_reachable")
        still = ", ".join(f"{item.get('kind')} {item.get('target')}" for item in result.get("still_reachable") or [] if isinstance(item, Mapping))
        out.append(_finding("Cut off from everything else", cut_off, "The probe pod could not reach the cluster's API, its name servers or any canary address." if cut_off
                            else "The probe pod could still reach: " + (still or "something it must not") + ". The cluster's network plugin is not enforcing the network policy.",
                            "Use a network plugin that enforces NetworkPolicy, or fix the policy, then check again. A cluster that does not enforce it must not run agents."))
        models = [item for item in result.get("models") or [] if isinstance(item, Mapping)]
        silent = [str(item.get("name")) for item in models if not item.get("reachable")]
        declared_tls = {item.name for item in stored.config.endpoints if item.tls}      # what the controller declared, never what the probe says about itself
        seen = {str(item.get("name")): item for item in models}
        unverified = [(name, clean_text(seen[name].get("reason") or "", 160) if name in seen else "") for name in sorted(declared_tls)
                      if models and name not in silent and not (name in seen and seen[name].get("verified") is True)]      # an older probe that omits "verified" fails closed
        if unverified:
            reasons = "; ".join(f"{name}" + (f" ({why})" if why else "") for name, why in unverified)
            words = ("The probe pod reached the model server " if len(unverified) == 1 else "The probe pod reached the model servers ") + reasons + \
                    ", but could not verify its TLS certificate against the one the cluster's configuration pins. A pod could then send a prompt to a server that is not the one you named."
            fix = ("Check that the model server speaks HTTPS with a certificate for its address, and that pin_sha256 or ca_pem_sha256 and certificate_pem in the cluster's configuration match it "
                   "(forgecommand cluster show), then check again.")
        else:
            words, fix = "", ""
        ok = bool(models) and not silent and not unverified
        if ok:
            words = "Every declared model server answered the probe pod" + (", and every TLS server's certificate was verified." if declared_tls else ".")
        elif silent:
            words = "The probe pod could not reach the model server " + ", ".join(silent) + "." + ((" " + words) if words else "")
        elif not unverified:
            words = "The probe pod could not reach the model server (none was tested)."
        out.append(_finding("Model servers", ok, words, fix or "Check the model server's address and port in the cluster's configuration, that it is running, and that the network policy allows it."))
        return out
