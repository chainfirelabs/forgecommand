"""What the cluster says about the pods the controller made: one watch thread per cluster (Stage 18b, D-037, D-045).

The thread lists the pods and events of one cluster, then watches them (``resourceVersion``, bookmarks, a time-out) and starts again with a fresh list whenever the cluster says its
history is too old (410 Gone).  It writes **evidence rows only** (``cluster_pods``, ``cluster_events``): bounded, redacted, untrusted - what a pod is doing, why it is waiting, why it
ended, the image it runs and a short tail of its log.  It never takes the controller's execution lock, never changes a task or a step, and has no way to run anything in a pod: there is no
exec and no port-forward anywhere in this module.

A watch that is alive is also the controller's proof that the cluster is reachable; every good answer refreshes the cluster's last contact.
"""
from __future__ import annotations

import logging
import sqlite3
import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import quote

from .kube_api import KubeError, KubernetesApi
from .kube_cluster import ClusterGateway, ClusterStore, clean_log, clean_text
from .kube_pod_spec import CONTAINER_NAME, JOB_PREFIX, LABEL_CLUSTER, PROBE_PREFIX

LOG = logging.getLogger("forgecommand")
WATCH_SLICE_SECONDS = 10          # each resource is watched this long, then the other one is, so both stay fresh with one thread
IDLE_SECONDS = 15.0
LOG_TAIL_BYTES = 8192
LOG_LIMIT_BYTES = 16384
MAX_EVENTS_KEPT = 400
MAX_PODS_KEPT = 300
MAX_PROBE_PODS_KEPT = 20
LIST_PAGE_SIZE = 500          # a list is read in pages, so one namespace with many events can never make an answer too big to read
LIST_MAX_PAGES = 20
BACKOFF_SECONDS = (2, 5, 10, 20, 30)


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


def selector(cluster_id: str) -> str:
    return quote(f"app.kubernetes.io/managed-by=forgecommand,{LABEL_CLUSTER}={cluster_id[:63]}", safe="")


def job_name_of(object_kind: str, name: str) -> str | None:
    """The name of the Job a pod or Job object belongs to, when it is one of ours."""
    if object_kind == "Job" and name.startswith((JOB_PREFIX, PROBE_PREFIX)):
        return name[:63]
    if object_kind == "Pod":
        base = name.rsplit("-", 1)[0] if "-" in name else name
        if base.startswith((JOB_PREFIX, PROBE_PREFIX)):
            return base[:63]
    return None


def pod_facts(pod: Mapping[str, Any]) -> dict[str, Any]:
    """The evidence in one pod object: its phase, the reason it waits or ended, its image, its exit code.  Every word is the cluster's, cleaned and cut."""
    meta, status = pod.get("metadata") or {}, pod.get("status") or {}
    owners = [item for item in meta.get("ownerReferences") or [] if isinstance(item, Mapping) and item.get("kind") == "Job"]
    reason, message = status.get("reason"), status.get("message")
    for condition in status.get("conditions") or []:
        if isinstance(condition, Mapping) and condition.get("type") == "PodScheduled" and condition.get("status") == "False":
            reason, message = condition.get("reason") or reason, condition.get("message") or message
    image_id, exit_code, restarts = None, None, 0
    for item in (status.get("containerStatuses") or [])[:8]:
        if not isinstance(item, Mapping) or item.get("name") != CONTAINER_NAME:
            continue       # only the container the controller made counts: a sidecar a webhook added says nothing about the agent
        image_id = item.get("imageID") or image_id
        restarts = max(restarts, int(item.get("restartCount") or 0))
        state = item.get("state") or {}
        waiting, terminated = state.get("waiting"), state.get("terminated")
        if isinstance(waiting, Mapping) and waiting.get("reason"):
            reason, message = waiting.get("reason"), waiting.get("message") or message
        if isinstance(terminated, Mapping):
            exit_code = terminated.get("exitCode") if isinstance(terminated.get("exitCode"), int) and not isinstance(terminated.get("exitCode"), bool) else exit_code
            if terminated.get("reason") and terminated.get("reason") != "Completed":
                reason, message = terminated.get("reason"), terminated.get("message") or message
    labels = meta.get("labels") or {}
    return {
        "pod_uid": clean_text(meta.get("uid"), 128), "pod_name": clean_text(meta.get("name"), 253), "job_name": clean_text(owners[0].get("name"), 63) if owners else None,
        "job_uid": clean_text(owners[0].get("uid"), 128) if owners else None,
        "role": labels.get("forgecommand-role") if labels.get("forgecommand-role") in ("agent", "probe") else None, "phase": clean_text(status.get("phase") or "Unknown", 32),
        "reason": clean_text(reason, 200) or None, "message": clean_text(message, 400) or None, "pod_ip": clean_text(status.get("podIP"), 80) or None,
        "image_id": clean_text(image_id, 400) or None, "exit_code": exit_code, "restart_count": min(restarts, 1_000_000), "created_at": clean_text(meta.get("creationTimestamp"), 40) or None,
        "deleting": bool(meta.get("deletionTimestamp")),
    }


class ClusterWatch:
    """The evidence writer of one cluster.  ``cycle`` is one list-and-watch round (the thread repeats it); tests call it directly."""

    def __init__(self, store: ClusterStore, gateway: ClusterGateway, *, clock: Callable[[], datetime] | None = None, slice_seconds: float | None = None,
                 idle_seconds: float | None = None, stop: threading.Event | None = None) -> None:
        self.store, self.gateway, self.cluster_id = store, gateway, gateway.cluster_id
        self._clock = clock or (lambda: datetime.now(UTC))
        self.slice_seconds = WATCH_SLICE_SECONDS if slice_seconds is None else slice_seconds
        self.idle_seconds = IDLE_SECONDS if idle_seconds is None else idle_seconds
        self.stop = stop or threading.Event()
        self.pod_version: str | None = None
        self.event_version: str | None = None
        self.relists = 0
        self.watches = 0
        self.failures = 0
        self._logged: set[str] = set()

    # ---- writing evidence
    def _now(self) -> str:
        return _iso(self._clock())

    def _write_pods(self, items: Iterable[Mapping[str, Any]], *, seen_complete: bool = False) -> None:
        now = self._now()
        uids: set[str] = set()
        known = self._known_jobs()
        with self.store.db.transaction() as connection:
            for pod in items:
                facts = pod_facts(pod)
                if not facts["pod_uid"] or not facts["pod_name"]:
                    continue
                if not self._ours(facts, known):
                    continue            # a pod that only carries our labels is not recorded: anyone who can create pods in the namespace can copy labels
                uids.add(facts["pod_uid"])
                connection.execute(
                    "INSERT INTO cluster_pods(cluster_id,pod_uid,pod_name,job_name,role,phase,reason,message,pod_ip,image_id,exit_code,restart_count,created_at,observed_at,deleted_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(cluster_id,pod_uid) DO UPDATE SET pod_name=excluded.pod_name,job_name=excluded.job_name,role=excluded.role,"
                    "phase=excluded.phase,reason=excluded.reason,message=excluded.message,pod_ip=excluded.pod_ip,image_id=COALESCE(excluded.image_id,cluster_pods.image_id),"
                    "exit_code=COALESCE(excluded.exit_code,cluster_pods.exit_code),restart_count=excluded.restart_count,observed_at=excluded.observed_at,deleted_at=excluded.deleted_at",
                    (self.cluster_id, facts["pod_uid"], facts["pod_name"], facts["job_name"], facts["role"], facts["phase"], facts["reason"], facts["message"], facts["pod_ip"], facts["image_id"],
                     facts["exit_code"], facts["restart_count"], facts["created_at"], now, now if facts["deleting"] else None))
            if seen_complete:
                # a complete list: the pods the cluster no longer has are gone (their rows stay as history)
                for row in connection.execute("SELECT pod_uid FROM cluster_pods WHERE cluster_id=? AND deleted_at IS NULL", (self.cluster_id,)).fetchall():
                    if row["pod_uid"] not in uids:
                        connection.execute("UPDATE cluster_pods SET deleted_at=? WHERE cluster_id=? AND pod_uid=?", (now, self.cluster_id, row["pod_uid"]))
            connection.execute("DELETE FROM cluster_pods WHERE cluster_id=? AND role='probe' AND pod_uid NOT IN (SELECT pod_uid FROM cluster_pods WHERE cluster_id=? AND role='probe' "
                               "ORDER BY observed_at DESC LIMIT ?)", (self.cluster_id, self.cluster_id, MAX_PROBE_PODS_KEPT))
            connection.execute("DELETE FROM cluster_pods WHERE cluster_id=? AND pod_uid NOT IN (SELECT pod_uid FROM cluster_pods WHERE cluster_id=? ORDER BY observed_at DESC LIMIT ?)",
                               (self.cluster_id, self.cluster_id, MAX_PODS_KEPT))

    def _known_jobs(self) -> dict[str, str | None]:
        """The Jobs this controller made for this cluster (name -> the uid the cluster gave the Job, once known)."""
        return {str(row["job_name"]): row["job_uid"] for row in self.store.db.query("SELECT job_name,job_uid FROM pod_job_tokens WHERE cluster_id=?", (self.cluster_id,))}

    @staticmethod
    def _ours(facts: Mapping[str, Any], known: Mapping[str, str | None]) -> bool:
        """Is this pod owned by a Job the controller made?  A step's pod must be owned by the Job with the uid the cluster gave that Job; a probe pod by a Job named like a probe."""
        name = facts.get("job_name")
        if not name or facts.get("role") is None:
            return False
        if str(name).startswith(PROBE_PREFIX):
            return facts["role"] == "probe"
        if name not in known:
            return False
        return known[name] is None or known[name] == facts.get("job_uid")

    def _mark_deleted(self, pod: Mapping[str, Any]) -> None:
        uid = clean_text((pod.get("metadata") or {}).get("uid"), 128)
        if uid:
            with self.store.db.transaction() as connection:
                connection.execute("UPDATE cluster_pods SET deleted_at=COALESCE(deleted_at,?),observed_at=? WHERE cluster_id=? AND pod_uid=?", (self._now(), self._now(), self.cluster_id, uid))

    def _write_events(self, items: Iterable[Mapping[str, Any]]) -> None:
        now = self._now()
        known = self._known_jobs()
        with self.store.db.transaction() as connection:
            for event in items:
                meta, involved = event.get("metadata") or {}, event.get("involvedObject") or {}
                kind, name = clean_text(involved.get("kind"), 32), clean_text(involved.get("name"), 253)
                job = job_name_of(kind, name)
                uid = clean_text(meta.get("uid"), 128)
                if job is None or not uid or not name:
                    continue            # only events about the Jobs and pods the controller made are kept
                if not job.startswith(PROBE_PREFIX) and job not in known:
                    continue
                count = event.get("count") if isinstance(event.get("count"), int) and not isinstance(event.get("count"), bool) and event.get("count") >= 1 else 1
                connection.execute(
                    "INSERT INTO cluster_events(cluster_id,event_uid,object_kind,object_name,job_name,event_type,reason,message,count,last_seen,observed_at) VALUES(?,?,?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(cluster_id,event_uid) DO UPDATE SET event_type=excluded.event_type,reason=excluded.reason,message=excluded.message,count=excluded.count,"
                    "last_seen=excluded.last_seen,observed_at=excluded.observed_at",
                    (self.cluster_id, uid, kind, name, job, clean_text(event.get("type"), 32) or None, clean_text(event.get("reason"), 100) or None, clean_text(event.get("message"), 400) or None,
                     min(count, 1_000_000), clean_text(event.get("lastTimestamp") or event.get("eventTime"), 40) or None, now))
            connection.execute("DELETE FROM cluster_events WHERE cluster_id=? AND event_uid NOT IN (SELECT event_uid FROM cluster_events WHERE cluster_id=? ORDER BY observed_at DESC, rowid DESC LIMIT ?)",
                               (self.cluster_id, self.cluster_id, MAX_EVENTS_KEPT))

    # ---- lists
    def _list_all(self, api: KubernetesApi, path: str) -> tuple[list[Any], str | None, bool]:
        """Read a list in pages of ``LIST_PAGE_SIZE`` (a namespace full of events, or of pods someone else made, is never one answer too big to read).  Returns the items, the
        resource version the list was taken at, and whether every page was read."""
        items: list[Any] = []
        token: str | None = None
        version: str | None = None
        joiner = "&" if "?" in path else "?"
        for _page in range(LIST_MAX_PAGES):
            page = f"{path}{joiner}limit={LIST_PAGE_SIZE}" + (f"&continue={quote(token, safe='')}" if token else "")
            status, answer = api.request("GET", page)
            if status != 200 or not isinstance(answer, Mapping):
                raise KubeError(f"the cluster's list could not be read (status {status})", status=status)
            items += list(answer.get("items") or [])
            meta = answer.get("metadata") or {}
            version = version or (str(meta.get("resourceVersion") or "") or None)
            token = meta.get("continue") if isinstance(meta.get("continue"), str) and meta.get("continue") else None
            if token is None:
                return items, version, True
        return items, version, False

    def relist(self, api: KubernetesApi, namespace: str) -> None:
        items, version, complete = self._list_all(api, f"/api/v1/namespaces/{namespace}/pods?labelSelector={selector(self.cluster_id)}")
        self._write_pods(items, seen_complete=complete)
        self.pod_version = version
        items, version, _complete = self._list_all(api, f"/api/v1/namespaces/{namespace}/events")
        self._write_events(items)
        self.event_version = version
        self.relists += 1
        self.store.touch(self.cluster_id)
        self._tail_logs(api, namespace)

    def _tail_logs(self, api: KubernetesApi, namespace: str) -> None:
        """A short, redacted tail of the log of every pod that is running or has just ended, as untrusted evidence for the person watching."""
        rows = self.store.db.query("SELECT pod_uid,pod_name,phase,log_tail FROM cluster_pods WHERE cluster_id=? AND deleted_at IS NULL AND role IS NOT NULL ORDER BY observed_at DESC LIMIT 20",
                                   (self.cluster_id,))
        for row in rows:
            if row["phase"] not in ("Running", "Succeeded", "Failed") or (row["phase"] != "Running" and row["log_tail"] is not None):
                continue
            try:
                text = api.request_text(f"/api/v1/namespaces/{namespace}/pods/{quote(row['pod_name'], safe='')}/log?limitBytes={LOG_LIMIT_BYTES}&tailLines=40")
            except KubeError:
                continue
            tail = clean_log(text, LOG_TAIL_BYTES)
            with self.store.db.transaction() as connection:
                connection.execute("UPDATE cluster_pods SET log_tail=? WHERE cluster_id=? AND pod_uid=?", (tail, self.cluster_id, row["pod_uid"]))

    # ---- watches
    def _watch(self, api: KubernetesApi, namespace: str, kind: str) -> None:
        pods = kind == "pods"
        version = self.pod_version if pods else self.event_version
        path = f"/api/v1/namespaces/{namespace}/{kind}?watch=1&allowWatchBookmarks=true&timeoutSeconds={max(1, int(self.slice_seconds))}"
        if version:
            path += f"&resourceVersion={quote(version, safe='')}"
        if pods:
            path += f"&labelSelector={selector(self.cluster_id)}"
        self.watches += 1
        for message in api.stream(path, total_seconds=self.slice_seconds + 5, idle_seconds=self.idle_seconds):
            if self.stop.is_set():
                return
            kind_of, body = message.get("type"), message.get("object") or {}
            if kind_of == "ERROR":
                code = body.get("code") if isinstance(body, Mapping) else None
                if code == 410:
                    raise KubeError("the cluster's history for this watch is too old", status=410, reason="gone")
                raise KubeError("the cluster's watch reported an error", status=code if isinstance(code, int) else None)
            new_version = str(((body.get("metadata") or {}).get("resourceVersion") or "")) if isinstance(body, Mapping) else ""
            if kind_of == "BOOKMARK":
                pass
            elif pods and kind_of in ("ADDED", "MODIFIED"):
                self._write_pods([body])
            elif pods and kind_of == "DELETED":
                self._mark_deleted(body)
            elif not pods and kind_of in ("ADDED", "MODIFIED"):
                self._write_events([body])
            if new_version:
                if pods:
                    self.pod_version = new_version
                else:
                    self.event_version = new_version
            self.store.touch(self.cluster_id)

    def cycle(self) -> None:
        """One round: a fresh list when the history is unknown or too old, then a slice of watching pods and a slice of watching events."""
        def work(api: KubernetesApi, namespace: str) -> None:
            if self.pod_version is None or self.event_version is None:
                self.relist(api, namespace)
            try:
                self._watch(api, namespace, "pods")
                self._watch(api, namespace, "events")
            except KubeError as exc:
                if exc.status == 410:
                    self.pod_version = self.event_version = None
                    self.relist(api, namespace)
                    return
                raise
            self._tail_logs(api, namespace)
        self.gateway.call(work)

    def run(self) -> None:
        delay = 0
        while not self.stop.is_set():
            try:
                self.cycle()
                delay = 0
                self.failures = 0
            except KubeError as exc:
                self.failures += 1
                if self.failures == 1 or self.failures % 20 == 0:
                    LOG.warning("cluster %s: the watch could not continue (%s)", self.cluster_id, str(exc)[:160])
                delay = min(delay + 1, len(BACKOFF_SECONDS))
                self.stop.wait(BACKOFF_SECONDS[delay - 1])
            except (sqlite3.Error, OSError):
                LOG.exception("cluster %s: the watch could not write its evidence", self.cluster_id)
                self.stop.wait(5.0)
            except Exception:  # noqa: BLE001 - one cluster's watch never stops the controller
                LOG.exception("cluster %s: the watch failed", self.cluster_id)
                self.stop.wait(10.0)


class ClusterWatchers:
    """Starts a watch thread for every cluster that can run steps (approved, or awaiting its test job) and stops it when the cluster no longer can."""

    def __init__(self, store: ClusterStore, gateways: Callable[[str], ClusterGateway], **options: Any) -> None:
        self.store, self._gateways, self._options = store, gateways, options
        self.threads: dict[str, tuple[threading.Thread, ClusterWatch]] = {}
        self.lock = threading.Lock()

    def wanted(self) -> list[str]:
        return [str(row["machine_id"]) for row in self.store.db.query(
            "SELECT machine_id FROM machine_identities WHERE kind='KUBERNETES' AND (state='APPROVED' OR (state='QUARANTINED' AND approval_json IS NOT NULL)) ORDER BY machine_id")]

    def sync(self) -> None:
        wanted = set(self.wanted())
        with self.lock:
            for cluster_id in list(self.threads):
                thread, watch = self.threads[cluster_id]
                if cluster_id not in wanted or not thread.is_alive():
                    watch.stop.set()
                    del self.threads[cluster_id]
            for cluster_id in sorted(wanted - set(self.threads)):
                watch = ClusterWatch(self.store, self._gateways(cluster_id), **self._options)
                thread = threading.Thread(target=watch.run, name=f"forgecommand-cluster-watch-{cluster_id}"[:60], daemon=True)
                self.threads[cluster_id] = (thread, watch)
                thread.start()

    def stop(self) -> None:
        with self.lock:
            for thread, watch in self.threads.values():
                watch.stop.set()
            threads = [thread for thread, _ in self.threads.values()]
            self.threads.clear()
        for thread in threads:
            thread.join(timeout=3)
