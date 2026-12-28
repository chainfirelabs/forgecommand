"""A faithful fake of the Kubernetes API, for the Stage 18b tests: a local HTTPS server on 127.0.0.1 with a test authority (made with the OpenSSL command-line tool), the real request and
response shapes for Jobs, Pods, pods/log, Events, NetworkPolicies and SelfSubjectAccessReview, watch streams with bookmarks, and the refusals a real cluster gives (409 already exists,
410 Gone, 403 quota exceeded, an admission refusal that also answers a dry run, 401, delete with a propagation policy and pods that go away a moment later).

It is not a Kubernetes: it has no scheduler.  When a Job is created it makes the Job's one pod, and (unless told the pod cannot be scheduled) runs ``pod_runner`` for it in a thread, which in
the tests is the real ``forgecommand-worker pod`` code with the environment the Job's own specification gives its container.
"""
from __future__ import annotations

import copy
import hashlib
import http.server
import json
import secrets
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

TOKEN = "example-token-0123456789"
NAMESPACE = "example-namespace"
IMAGE_REPOSITORY = "registry.example.test/forgecommand-worker"
DEFAULT_PERMISSIONS = {
    ("batch", "jobs", None, "create"), ("batch", "jobs", None, "get"), ("batch", "jobs", None, "list"), ("batch", "jobs", None, "watch"), ("batch", "jobs", None, "delete"),
    ("", "pods", None, "get"), ("", "pods", None, "list"), ("", "pods", None, "watch"), ("", "pods", "log", "get"), ("", "events", None, "list"), ("", "events", None, "watch"),
    ("networking.k8s.io", "networkpolicies", None, "get"), ("networking.k8s.io", "networkpolicies", None, "list"),
}


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def status(code: int, reason: str, message: str) -> dict[str, Any]:
    return {"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure", "message": message, "reason": reason, "code": code}


def make_authority(directory: Path) -> tuple[Path, Path, Path]:
    """A test authority and a server certificate for 127.0.0.1 (the OpenSSL command-line tool)."""
    def run(*arguments: str) -> None:
        subprocess.run(["openssl", *arguments], check=True, capture_output=True, cwd=directory)
    run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", "ca.key")
    (directory / "ca.cnf").write_text("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=Example cluster authority\n")
    run("req", "-new", "-x509", "-config", "ca.cnf", "-key", "ca.key", "-sha256", "-days", "3", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign", "-out", "ca.crt")
    run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", "server.key")
    (directory / "server.cnf").write_text("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=cluster.example.test\n")
    run("req", "-new", "-config", "server.cnf", "-key", "server.key", "-out", "server.csr")
    (directory / "server.ext").write_text("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost,DNS:cluster.example.test\n")
    run("x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2", "-sha256", "-extfile", "server.ext", "-out", "server.crt")
    return directory / "ca.crt", directory / "server.crt", directory / "server.key"


@dataclass
class PodContext:
    """What a running pod is given by the fake cluster: the environment its container specification says, a place to write its log, and the way the cluster kills it."""

    cluster: "FakeKube"
    pod: dict[str, Any]
    environ: dict[str, str]
    args: list[str]
    stop: threading.Event = field(default_factory=threading.Event)
    log: list[str] = field(default_factory=list)
    killed_for: str | None = None

    def say(self, text: str) -> None:
        self.log.append(text)


PodRunner = Callable[[PodContext], int]


class FakeKube:
    def __init__(self, *, pod_runner: PodRunner | None = None, namespace: str = NAMESPACE, token: str = TOKEN, image_digest: str = "a" * 64) -> None:
        self.directory = Path(tempfile.mkdtemp(prefix="fake-kube-"))
        self.namespace, self.token, self.image_digest = namespace, token, image_digest
        self.pod_runner = pod_runner
        self.lock = threading.RLock()
        self.changed = threading.Condition(self.lock)
        self.version = 100
        self.jobs: dict[str, dict[str, Any]] = {}
        self.pods: dict[str, dict[str, Any]] = {}
        self.contexts: dict[str, PodContext] = {}
        self.events: dict[str, dict[str, Any]] = {}
        self.policies: dict[str, dict[str, Any]] = {}
        self.history: dict[str, list[tuple[int, str, dict[str, Any]]]] = {"pods": [], "events": [], "jobs": []}
        self.compacted_before = 0                  # watches from a resourceVersion older than this get 410 Gone
        self.gone_mode = "http"                    # "http": a 410 answer; "stream": an ERROR event inside the stream
        self.requests: list[tuple[str, str]] = []
        self.permissions = set(DEFAULT_PERMISSIONS)
        self.quota: str | None = None              # "create": the Job is refused (403 exceeded quota); "pods": the Job is made, its pod is not (FailedCreate)
        self.admission: str | None = None          # a message: every create (and every dry run) is refused by an admission rule
        self.invalid: str | None = None            # a message: 422 Invalid
        self.unschedulable = False                 # pods stay Pending with PodScheduled=False
        self.pod_image_id: str | None = None       # what pods report as their imageID (default: the configured repository at image_digest)
        self.finish_image_id: str | None = None    # the imageID a pod reports when it ends, when that is not the one it ran with
        self.no_image_id = False                   # the runtime names no imageID for the running container
        self.status_lag = 0.0                      # seconds before the API shows the pod as Running with its container started (the pod's code runs from the start)
        self.start_delay = 0.0
        self.fail_creates = 0                      # the next this-many Job creations are answered 503 (a moment's trouble)
        self.list_pages: list[tuple[str, int]] = []      # (kind, page size) of every paged list that was asked for
        self.delete_lag = 0.0                      # how long pods outlive their deleted Job
        self.watch_bookmark_seconds = 0.3
        self.drip_watch = False                    # a watch sends one byte at a time and never a whole line (a server that tries to keep a reader for ever)
        self.refuse_deletes = False                # a stuck cluster: the delete is accepted but nothing goes away
        self.unauthorised = False
        self.watch_starts = 0
        self.lists = 0
        self.threads: list[threading.Thread] = []
        self.delete_bodies: list[Any] = []
        self.pod_extra: Callable[[dict[str, Any]], None] | None = None
        ca, certificate, key = make_authority(self.directory)
        self.ca_pem = ca.read_text()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(certificate), str(key))
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *arguments: object) -> None:
                return

            def do_GET(self) -> None:  # noqa: N802
                fake.handle(self, "GET")

            def do_POST(self) -> None:  # noqa: N802
                fake.handle(self, "POST")

            def do_DELETE(self) -> None:  # noqa: N802
                fake.handle(self, "DELETE")

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.url = f"https://localhost:{self.port}"       # (a name: a stored key is bound to a host name, never an address)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    # ---- life
    def stop(self) -> None:
        for context in list(self.contexts.values()):
            context.stop.set()
        for thread in list(self.threads):
            thread.join(timeout=20)
        self.server.shutdown()
        self.server.server_close()
        shutil.rmtree(self.directory, ignore_errors=True)

    # ---- state helpers
    def _bump(self) -> int:
        self.version += 1
        return self.version

    def _record(self, kind: str, event_type: str, obj: dict[str, Any]) -> None:
        with self.changed:
            version = self._bump()
            obj.setdefault("metadata", {})["resourceVersion"] = str(version)
            self.history[kind].append((version, event_type, copy.deepcopy(obj)))
            self.changed.notify_all()

    def add_event(self, *, involved_kind: str, involved_name: str, reason: str, message: str, event_type: str = "Normal") -> None:
        uid = secrets.token_hex(8)
        event = {"apiVersion": "v1", "kind": "Event", "metadata": {"name": f"{involved_name}.{uid}", "namespace": self.namespace, "uid": uid},
                 "involvedObject": {"kind": involved_kind, "name": involved_name, "namespace": self.namespace}, "reason": reason, "message": message, "type": event_type, "count": 1,
                 "lastTimestamp": _now()}
        self.events[uid] = event
        self._record("events", "ADDED", event)

    def compact(self) -> None:
        """Forget the history: a watch resumed from any earlier resourceVersion is told it is Gone."""
        with self.changed:
            self.compacted_before = self.version + 1
            for kind in self.history:
                self.history[kind] = []

    # ---- jobs and pods
    def _job_object(self, manifest: dict[str, Any]) -> dict[str, Any]:
        job = copy.deepcopy(manifest)
        meta = job.setdefault("metadata", {})
        meta.update({"uid": secrets.token_hex(16), "namespace": self.namespace, "creationTimestamp": _now(), "generation": 1})
        job["status"] = {"active": 0}
        return job

    def create_job(self, manifest: dict[str, Any]) -> dict[str, Any]:
        job = self._job_object(manifest)
        name = job["metadata"]["name"]
        with self.changed:
            self.jobs[name] = job
            self._record("jobs", "ADDED", job)
        self.add_event(involved_kind="Job", involved_name=name, reason="SuccessfulCreate", message="Created pod")
        if self.quota == "pods":
            self.add_event(involved_kind="Job", involved_name=name, reason="FailedCreate", event_type="Warning",
                           message=f'Error creating: pods "{name}-x" is forbidden: exceeded quota: example-quota, requested: pods=1, used: pods=10, limited: pods=10')
            return job
        thread = threading.Thread(target=self._run_job, args=(name,), daemon=True)
        self.threads.append(thread)
        thread.start()
        return job

    def _make_pod(self, job: dict[str, Any]) -> dict[str, Any]:
        template = job["spec"]["template"]
        name = f"{job['metadata']['name']}-{secrets.token_hex(3)[:5]}"
        pod = {"apiVersion": "v1", "kind": "Pod",
               "metadata": {"name": name, "namespace": self.namespace, "uid": secrets.token_hex(16), "creationTimestamp": _now(), "labels": dict(template["metadata"].get("labels") or {}),
                            "annotations": dict(template["metadata"].get("annotations") or {}),
                            "ownerReferences": [{"apiVersion": "batch/v1", "kind": "Job", "name": job["metadata"]["name"], "uid": job["metadata"]["uid"], "controller": True}]},
               "spec": copy.deepcopy(template["spec"]), "status": {"phase": "Pending", "podIP": "127.0.0.1"}}
        if self.pod_extra:
            self.pod_extra(pod)
        return pod

    def _set_pod(self, name: str, mutate: Callable[[dict[str, Any]], None], event_type: str = "MODIFIED") -> None:
        with self.changed:
            pod = self.pods.get(name)
            if pod is None:
                return
            mutate(pod)
            self._record("pods", event_type, pod)

    def _image_id(self) -> str:
        return self.pod_image_id or f"{IMAGE_REPOSITORY}@sha256:{self.image_digest}"

    def _run_job(self, job_name: str) -> None:
        with self.lock:
            job = self.jobs.get(job_name)
            if job is None:
                return
            pod = self._make_pod(job)
            self.pods[pod["metadata"]["name"]] = pod
            self._record("pods", "ADDED", pod)
        name = pod["metadata"]["name"]
        if self.unschedulable:
            self._set_pod(name, lambda item: item["status"].update({"conditions": [{"type": "PodScheduled", "status": "False", "reason": "Unschedulable",
                                                                                    "message": "0/3 nodes are available: 3 Insufficient memory."}]}))
            self.add_event(involved_kind="Pod", involved_name=name, reason="FailedScheduling", event_type="Warning", message="0/3 nodes are available: 3 Insufficient memory.")
            return
        time.sleep(self.start_delay)
        if name not in self.pods:
            return
        self.add_event(involved_kind="Pod", involved_name=name, reason="Scheduled", message=f"Successfully assigned {self.namespace}/{name} to example-node")
        def running(item: dict[str, Any]) -> None:
            item["status"].update({"phase": "Running", "startTime": _now(), "containerStatuses": [
                {"name": "agent", "image": job["spec"]["template"]["spec"]["containers"][0]["image"], "imageID": "" if self.no_image_id else self._image_id(), "restartCount": 0, "ready": True,
                 "state": {"running": {"startedAt": _now()}}}]})
        if self.status_lag:
            # the container runs, but the cluster's API says so only after a while (the kubelet's status update is late)
            late = threading.Timer(self.status_lag, lambda: self._set_pod(name, running))
            late.daemon = True
            self.threads.append(late)
            late.start()
        else:
            self._set_pod(name, running)
        self.add_event(involved_kind="Pod", involved_name=name, reason="Started", message="Started container agent")
        container = job["spec"]["template"]["spec"]["containers"][0]
        environ = self._environment(container, pod)
        context = PodContext(self, pod, environ, list(container.get("args") or []))
        self.contexts[name] = context
        code = 1
        try:
            code = self.pod_runner(context) if self.pod_runner is not None else 1
        except Exception as exc:  # noqa: BLE001 - a pod that crashes is a pod that ended
            context.say(f"crashed: {type(exc).__name__}")
        self._finish_pod(name, job_name, code, context)

    @staticmethod
    def _environment(container: dict[str, Any], pod: dict[str, Any]) -> dict[str, str]:
        env: dict[str, str] = {}
        for item in container.get("env") or []:
            if "value" in item:
                env[item["name"]] = item["value"]
            elif "valueFrom" in item:
                path = item["valueFrom"]["fieldRef"]["fieldPath"]
                env[item["name"]] = pod["metadata"]["name"] if path == "metadata.name" else pod["metadata"]["uid"] if path == "metadata.uid" else ""
        return env

    def _finish_pod(self, name: str, job_name: str, code: int, context: PodContext) -> None:
        reason = context.killed_for
        def end(pod: dict[str, Any]) -> None:
            state = {"terminated": {"exitCode": code, "reason": reason or ("Completed" if code == 0 else "Error"), "finishedAt": _now()}}
            pod["status"].update({"phase": "Succeeded" if code == 0 and not reason else "Failed", "containerStatuses": [
                {**(pod["status"].get("containerStatuses") or [{}])[0], "imageID": self.finish_image_id or self._image_id(), "ready": False, "state": state}]})
        self._set_pod(name, end)
        with self.changed:
            job = self.jobs.get(job_name)
            if job is not None:
                ok = code == 0 and not reason
                job["status"] = {"active": 0, "succeeded": 1 if ok else 0, "failed": 0 if ok else 1, "conditions": [
                    {"type": "Complete" if ok else "Failed", "status": "True", "reason": "CompletionsReached" if ok else (reason or "BackoffLimitExceeded"), "lastTransitionTime": _now()}]}
                self._record("jobs", "MODIFIED", job)

    def kill_pod(self, pod_name: str, reason: str) -> None:
        """The cluster kills a pod (out of memory, its deadline): the pod's code is told to stop at once and says nothing more."""
        context = self.contexts.get(pod_name)
        if context is not None:
            context.killed_for = reason
            context.stop.set()

    def delete_job(self, name: str) -> bool:
        with self.changed:
            job = self.jobs.get(name)
            if job is None:
                return False
            if self.refuse_deletes:
                return True
            del self.jobs[name]
            self._record("jobs", "DELETED", job)
        doomed = [pod_name for pod_name, pod in list(self.pods.items()) if any(owner.get("name") == name for owner in pod["metadata"].get("ownerReferences") or [])]

        def remove() -> None:
            for pod_name in doomed:
                context = self.contexts.get(pod_name)
                if context is not None:
                    context.killed_for = context.killed_for or "Terminated"
                    context.stop.set()
            time.sleep(self.delete_lag)
            with self.changed:
                for pod_name in doomed:
                    pod = self.pods.pop(pod_name, None)
                    if pod is not None:
                        self._record("pods", "DELETED", pod)
        if self.delete_lag:
            threading.Thread(target=remove, daemon=True).start()
        else:
            remove()
        return True

    # ---- HTTP
    def handle(self, request: http.server.BaseHTTPRequestHandler, method: str) -> None:
        parts = urllib.parse.urlsplit(request.path)
        query = {key: values[-1] for key, values in urllib.parse.parse_qs(parts.query).items()}
        self.requests.append((method, request.path))
        length = int(request.headers.get("Content-Length") or 0)
        body = json.loads(request.rfile.read(length)) if length else None
        if self.unauthorised or request.headers.get("Authorization") != f"Bearer {self.token}":
            return self._send(request, 401, status(401, "Unauthorized", "Unauthorized"))
        path = parts.path
        ns = f"/namespaces/{self.namespace}"
        try:
            if path == "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews" and method == "POST":
                spec = body["spec"]["resourceAttributes"]
                key = (spec.get("group", ""), spec.get("resource"), spec.get("subresource"), spec.get("verb"))
                return self._send(request, 201, {"kind": "SelfSubjectAccessReview", "status": {"allowed": key in self.permissions}})
            if path == f"/apis/batch/v1{ns}/jobs" and method == "POST":
                return self._create_job_request(request, body, query)
            if path == f"/apis/batch/v1{ns}/jobs" and method == "GET":
                return self._send(request, 200, {"kind": "JobList", "metadata": {"resourceVersion": str(self.version)}, "items": list(self.jobs.values())})
            if path.startswith(f"/apis/batch/v1{ns}/jobs/"):
                name = path.rsplit("/", 1)[1]
                if method == "GET":
                    job = self.jobs.get(name)
                    return self._send(request, 200, job) if job else self._send(request, 404, status(404, "NotFound", f'jobs.batch "{name}" not found'))
                if method == "DELETE":
                    self.delete_bodies.append(body)
                    assert (body or {}).get("propagationPolicy") in ("Background", "Foreground", "Orphan", None)
                    return self._send(request, 200, {"kind": "Status", "status": "Success"}) if self.delete_job(name) else self._send(request, 404, status(404, "NotFound", f'jobs.batch "{name}" not found'))
            if path == f"/api/v1{ns}/pods" and method == "GET":
                return self._list_or_watch(request, "pods", query)
            if path == f"/api/v1{ns}/events" and method == "GET":
                return self._list_or_watch(request, "events", query)
            if path.startswith(f"/api/v1{ns}/pods/") and method == "GET":
                rest = path.split("/pods/", 1)[1]
                name, _, sub = rest.partition("/")
                pod = self.pods.get(name)
                if pod is None:
                    return self._send(request, 404, status(404, "NotFound", f'pods "{name}" not found'))
                if sub == "log":
                    context = self.contexts.get(name)
                    limit = int(query.get("limitBytes") or 1 << 20)
                    text = "\n".join(context.log) + "\n" if context else ""
                    return self._send(request, 200, text.encode()[-limit:], content_type="text/plain")
                return self._send(request, 200, pod)
            if path == f"/apis/networking.k8s.io/v1{ns}/networkpolicies" and method == "GET":
                return self._send(request, 200, {"kind": "NetworkPolicyList", "metadata": {"resourceVersion": str(self.version)}, "items": list(self.policies.values())})
            return self._send(request, 404, status(404, "NotFound", f"the server could not find the requested resource: {path}"))
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            return

    def _create_job_request(self, request: http.server.BaseHTTPRequestHandler, manifest: dict[str, Any], query: dict[str, str]) -> None:
        name = manifest["metadata"]["name"]
        dry = query.get("dryRun") == "All"
        if "forgecommand-role" not in (manifest["metadata"].get("labels") or {}):
            return self._send(request, 422, status(422, "Invalid", "Job.batch is invalid: metadata.labels: Required value"))
        if self.admission:
            return self._send(request, 403, status(403, "Forbidden", f'admission webhook "policy.example.test" denied the request: {self.admission}'))
        if self.invalid:
            return self._send(request, 422, status(422, "Invalid", f'Job.batch "{name}" is invalid: {self.invalid}'))
        if self.quota == "create" and not dry:
            return self._send(request, 403, status(403, "Forbidden", f'jobs.batch "{name}" is forbidden: exceeded quota: example-quota, requested: count/jobs.batch=1, used: count/jobs.batch=5, limited: count/jobs.batch=5'))
        if self.fail_creates > 0 and not dry:
            self.fail_creates -= 1
            return self._send(request, 503, status(503, "ServiceUnavailable", "the API server is overloaded"))
        if name in self.jobs:
            return self._send(request, 409, status(409, "AlreadyExists", f'jobs.batch "{name}" already exists'))
        if dry:
            return self._send(request, 201, self._job_object(manifest))
        job = self.create_job(manifest)
        self._send(request, 201, job)

    def _selected(self, kind: str, selector: str) -> Callable[[dict[str, Any]], bool]:
        wanted = [item.split("=", 1) for item in urllib.parse.unquote(selector).split(",") if "=" in item] if selector else []
        return lambda obj: all((obj.get("metadata", {}).get("labels") or {}).get(key) == value for key, value in wanted)

    def _list_or_watch(self, request: http.server.BaseHTTPRequestHandler, kind: str, query: dict[str, str]) -> None:
        match = self._selected(kind, query.get("labelSelector", ""))
        if query.get("watch") not in ("1", "true"):
            with self.lock:
                self.lists += 1
                items = [copy.deepcopy(item) for item in (self.pods if kind == "pods" else self.events).values() if match(item)]
                metadata: dict[str, Any] = {"resourceVersion": str(self.version)}
                limit = int(query.get("limit") or 0)
                if limit:
                    self.list_pages.append((kind, limit))
                    start = int(query.get("continue") or 0)
                    if start + limit < len(items):
                        metadata["continue"] = str(start + limit)
                    items = items[start:start + limit]
                return self._send(request, 200, {"kind": "PodList" if kind == "pods" else "EventList", "metadata": metadata, "items": items})
        self.watch_starts += 1
        since = int(query.get("resourceVersion") or 0)
        if since and since < self.compacted_before:
            if self.gone_mode == "http":
                return self._send(request, 410, status(410, "Expired", "too old resource version"))
        request.send_response(200)
        request.send_header("Content-Type", "application/json")
        request.send_header("Transfer-Encoding", "chunked")
        request.end_headers()

        def chunk(value: dict[str, Any]) -> None:
            data = (json.dumps(value) + "\n").encode()
            request.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
            request.wfile.flush()

        if self.drip_watch:
            try:
                for _ in range(120):
                    request.wfile.write(b"1\r\nx\r\n")
                    request.wfile.flush()
                    time.sleep(0.2)
            except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                pass
            return
        deadline = time.monotonic() + float(query.get("timeoutSeconds") or 5)
        position = since
        last_bookmark = time.monotonic()
        try:
            if since and since < self.compacted_before and self.gone_mode == "stream":
                chunk({"type": "ERROR", "object": status(410, "Expired", "too old resource version")})
                position = None
            while position is not None and time.monotonic() < deadline:
                with self.changed:
                    pending = [entry for entry in self.history[kind] if entry[0] > position and match(entry[2])]
                    if not pending:
                        self.changed.wait(timeout=0.1)
                for version, event_type, obj in pending:
                    chunk({"type": event_type, "object": obj})
                    position = max(position, version)
                if time.monotonic() - last_bookmark >= self.watch_bookmark_seconds and query.get("allowWatchBookmarks") in ("1", "true"):
                    last_bookmark = time.monotonic()
                    chunk({"type": "BOOKMARK", "object": {"kind": "Pod" if kind == "pods" else "Event", "metadata": {"resourceVersion": str(self.version)}}})
                    position = max(position, self.version) if not pending else position
            request.wfile.write(b"0\r\n\r\n")
            request.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            return

    @staticmethod
    def _send(request: http.server.BaseHTTPRequestHandler, code: int, value: Any, *, content_type: str = "application/json") -> None:
        data = value if isinstance(value, bytes) else json.dumps(value).encode()
        request.send_response(code)
        request.send_header("Content-Type", content_type)
        request.send_header("Content-Length", str(len(data)))
        request.end_headers()
        request.wfile.write(data)
