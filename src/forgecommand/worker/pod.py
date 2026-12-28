"""``forgecommand-worker pod``: the worker in single-job mode, as a Kubernetes pod (Stage 18b, D-037, D-045).

A pod holds no Kubernetes credential.  What it is given, in its environment, is one **one-use job token**, the fingerprint of the controller's authority, and the controller's address.
Its life:

1. fetch the controller's authority certificate and check its fingerprint (the way an enrollment does), make a key *in the pod*, and **redeem the token once** for a job certificate
   bound to this one job (the pod tells the controller its own name and uid, which the controller compares with what the cluster says);
2. **the network tripwire**: the cluster's API address, the name servers and the configured canary addresses must all be unreachable (a cluster whose network plugin ignores the
   network policy fails here); the pod's measured isolation (``/proc/self/uid_map`` and the sandbox's own self-test) must be what its cluster was approved for;
3. **report** both to the controller.  The controller gives the pod no input until a good report is in; a pod that fails either check says so and ends without running anything;
4. run the one job with the same code as any worker (``WorkerRunner.run_single``: the heartbeat, the fence, the activity feed, the executor, the bundles), upload partial work on any
   stop, and end.

Everything the controller sends is checked as for any worker; everything this pod says is evidence.  ``--probe`` is the same pod without a token, used by ``forgecommand cluster
check`` to show that the controller's listener is reachable and nothing else is.
"""
from __future__ import annotations

import dataclasses
import json
import logging
import os
import random
import signal
import socket
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

from .. import __version__
from ..check_job_runner import ISOLATION_WAIT_SECONDS, _reachable, network_isolation
from ..errors import ConductorError
from ..inference_policy import TRUST_DIRECTORY, InferenceNetworkPolicy, InferenceTargetRefused, single_certificate_digest, connect_checked
from ..kube_pod_spec import PROBE_RESULT_MARKER, SNAPSHOT_MOUNT
from ..machine_ca import MachineAuthorityError
from ..runtime.pod_only import POD_MODE_ENVIRONMENT, PodOnlyAttestation, PodOnlyRefused
from .client import ControllerClient, ControllerUnreachable, fetch_authority
from .config import WorkerConfig, WorkerEndpoint
from .folders_report import features_of, prepare_pod_snapshot_dir
from .identity import WorkerIdentity
from .main import this_process_only
from .runner import SingleJob, WorkerRunner
from ..worker_protocol import WORKER_FEATURES
from .selftest import _check, agent_check, git_check, run_self_test

LOG = logging.getLogger("forgecommand.worker.pod")
REDEEM_PATH = "/worker/v1/pod/redeem"
EXIT_REFUSED = 2          # the controller would not take the pod's credential
EXIT_UNSAFE = 3           # the pod is not cut off from the network, or is not isolated as its cluster was approved for: it ran nothing
EXIT_FAILED = 1


class PodError(ConductorError):
    """The pod cannot start; the words say what is missing."""


def say(text: str) -> None:
    """A plain line in the pod's log, which the cluster's operator reads with `kubectl logs`."""
    print(text, file=sys.stderr, flush=True)


@dataclass(frozen=True)
class PodEnvironment:
    token: str | None
    host: str
    port: int
    server_name: str
    fingerprint: str
    job: str
    isolation: str
    agent: str
    root: Path
    canaries: tuple[tuple[str, int], ...]
    pod_name: str
    pod_uid: str
    probe_targets: Mapping[str, Any] = field(default_factory=dict)
    start_seconds: int = 120            # how long the controller keeps this pod's credential waiting (the cluster's start window): how long the pod keeps asking


def _seconds(text: str | None, default: int) -> int:
    return int(text) if text and text.isdigit() and 1 <= int(text) <= 86400 else default


def read_environment(environ: Mapping[str, str], *, need_token: bool = True) -> PodEnvironment:
    def need(name: str) -> str:
        value = environ.get(name, "")
        if not value or len(value) > 4096 or "\x00" in value:
            raise PodError(f"This pod was started without {name}, which the controller puts in the Job it makes. Nothing was run. The Job was not made by ForgeCommand, or was changed.")
        return value

    token = need("FORGECOMMAND_POD_TOKEN") if need_token else None
    controller = need("FORGECOMMAND_POD_CONTROLLER")
    host, separator, port_text = controller.rpartition(":")
    host = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    if not separator or not port_text.isdigit() or not 1 <= int(port_text) <= 65535 or not host:
        raise PodError("FORGECOMMAND_POD_CONTROLLER is not an address and port. Nothing was run.")
    fingerprint = need("FORGECOMMAND_POD_AUTHORITY_FINGERPRINT")
    if len(fingerprint) != 64 or set(fingerprint) - set("0123456789abcdef"):
        raise PodError("FORGECOMMAND_POD_AUTHORITY_FINGERPRINT is not a sha256 fingerprint. Nothing was run.")
    isolation = need("FORGECOMMAND_POD_ISOLATION")
    if isolation not in ("sandbox", "pod-only"):
        raise PodError("FORGECOMMAND_POD_ISOLATION is neither sandbox nor pod-only. Nothing was run.")
    try:
        canaries = tuple((str(host_), int(port_)) for host_, port_ in json.loads(environ.get("FORGECOMMAND_POD_CANARIES") or "[]"))
        targets = json.loads(environ.get("FORGECOMMAND_POD_PROBE_TARGETS") or "{}")
    except (ValueError, TypeError):
        raise PodError("The pod's canary list is not readable. Nothing was run.") from None
    return PodEnvironment(
        token=token, host=host, port=int(port_text), server_name=environ.get("FORGECOMMAND_POD_SERVER_NAME") or host, fingerprint=fingerprint, job=need("FORGECOMMAND_POD_JOB"),
        isolation=isolation, agent=need("FORGECOMMAND_POD_AGENT"), root=Path(need("FORGECOMMAND_POD_ROOT")), canaries=canaries, pod_name=need("FORGECOMMAND_POD_NAME"),
        pod_uid=need("FORGECOMMAND_POD_UID"), probe_targets=targets if isinstance(targets, dict) else {},
        start_seconds=_seconds(environ.get("FORGECOMMAND_POD_START_SECONDS"), 120))


# ---------------------------------------------------------------------------------------------- what the pod measures about itself

def measure_isolation() -> dict[str, Any]:
    """Does this pod have a user namespace of its own?  The user-id map of a process in the host's namespace maps every id to itself; inside a user namespace it does not."""
    try:
        text = Path("/proc/self/uid_map").read_text(encoding="ascii")
    except OSError:
        return {"user_namespace": False, "uid_map": "unreadable"}
    own = False
    for line in text.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[2].isdigit() and not (fields[0] == "0" and fields[1] == "0" and int(fields[2]) >= 4294967295):
            own = True
    return {"user_namespace": own, "uid_map": " | ".join(" ".join(line.split()) for line in text.splitlines())[:200]}


def nameservers() -> list[tuple[str, int]]:
    found: list[tuple[str, int]] = []
    try:
        for line in Path("/etc/resolv.conf").read_text().splitlines():
            fields = line.split()
            if len(fields) >= 2 and fields[0] == "nameserver" and (fields[1], 53) not in found:
                found.append((fields[1], 53))
    except OSError:
        pass
    return found[:4]


def api_address(environ: Mapping[str, str]) -> list[tuple[str, int]]:
    host, port = environ.get("KUBERNETES_SERVICE_HOST"), environ.get("KUBERNETES_SERVICE_PORT")
    return [(host, int(port))] if host and port and port.isdigit() else []


@dataclass
class PodSeams:
    """What tests replace.  Production uses the defaults: the real reachability test, the real measurement and the real self-test."""

    reachable: Callable[[str, int, float], bool] = _reachable
    connector: Callable[..., socket.socket] | None = None            # the probe's TLS handshake opens its connection through this (None: a real connection); tests redirect an address
    measure_isolation: Callable[[], dict[str, Any]] = measure_isolation
    tripwire_wait: float = ISOLATION_WAIT_SECONDS
    full_self_test: bool = True            # False: only the quick checks (tests of the surrounding code)
    nameservers: Callable[[], list[tuple[str, int]]] = nameservers
    say: Callable[[str], None] = say                                   # where the pod's plain-words lines go (its log)
    emit: Callable[[str], None] = field(default=lambda text: print(text, flush=True))      # where the probe's one result line goes (its log)
    on_runner: Callable[[Any], None] | None = None                     # called with the runner just before it runs the job
    pause: Callable[[float], bool] = field(default=lambda seconds: bool(time.sleep(seconds)))   # waits; True means stop waiting and give up
    contain_processes: bool = False                                    # True: stopping a pod-only agent ends every other process of the pod's user (the real pod process only)
    signals: bool = False                                              # True: SIGTERM and SIGINT stop the step the safe way (the real pod process; tests drive the same path by hand)
    termination: "_Termination | None" = None                          # tests: the object the signal handlers would call
    snapshot_volume: str = SNAPSHOT_MOUNT                              # RC-F2: where the pod's memory-backed snapshot volume is mounted (tests: a scratch folder)


def pod_self_test(config: WorkerConfig, running: str, seams: PodSeams) -> dict[str, Any]:
    if running == "sandbox":
        return run_self_test(config, quick=not seams.full_self_test)
    reason = "not used: this pod runs without the worker's sandbox (a lower trust level)"
    return {"sandbox": _check(False, reason), "network": _check(False, reason), "read_only_root": _check(False, reason), "git": git_check(), "model_runtime": agent_check(config)}


# ---------------------------------------------------------------------------------------------- the pod's life

def _config_from(env: PodEnvironment, redeemed: Mapping[str, Any]) -> WorkerConfig:
    endpoints = tuple(WorkerEndpoint(name=item["name"], url=item["url"], model_identity=item["model_identity"], served_model_id=item["served_model_id"],
                                     context_capacity=int(item.get("context_capacity") or 65536), max_output_tokens=int(item.get("max_output_tokens") or 8192),
                                     supports_developer_role=bool(item.get("supports_developer_role")), supports_multiple_system_messages=bool(item.get("supports_multiple_system_messages")))
                      for item in redeemed["endpoints"])
    return WorkerConfig(root=env.root, controller=f"{env.host}:{env.port}", server_name=env.server_name, concurrency=1, agent_executable=env.agent, endpoints=endpoints,
                        inference_network_policy=redeemed.get("inference_network_policy"), retention_days=1)


def write_inference_trust(root: Path, items: Any) -> None:
    """Store the certificates the controller says this pod must trust for its HTTPS model servers, as ``<root>/inference-trust/<sha256 of the certificate's DER>.pem``.

    Each digest is recomputed here from the certificate itself, so what is written is exactly what its name says.  A file that already holds the same certificate is left alone; one that
    holds anything else is never overwritten.  Anything unexpected raises ``PodError`` in plain words; the pod then runs nothing."""
    if not items:
        return
    malformed = "The controller sent this pod certificates to trust for its model servers in a form the pod cannot read, so the pod stopped rather than reach a model server it cannot verify. Update the pod's image and the controller together, then try again."
    if not isinstance(items, list) or not all(isinstance(item, dict) and isinstance(item.get("sha256"), str) and isinstance(item.get("pem"), str) for item in items):
        raise PodError(malformed)
    directory = Path(root) / TRUST_DIRECTORY
    try:
        os.chmod(root, 0o700)
        directory.mkdir(mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)
        for item in items:
            try:
                digest = single_certificate_digest(item["pem"], "A certificate the controller sent this pod")
            except InferenceTargetRefused as exc:
                raise PodError("A certificate the controller sent this pod to trust is not one readable certificate, so the pod stopped rather than reach a model server it cannot verify. "
                               "Check the cluster's model endpoint certificates on the controller, then try again.") from exc
            if digest != item["sha256"]:
                raise PodError(f"A certificate the controller sent this pod does not match the fingerprint it was sent under ({item['sha256']}), so it was not trusted and the pod stopped. "
                               "Check the cluster's model endpoint certificates on the controller, then try again.")
            _store_trust_file(directory / f"{digest}.pem", item["pem"].strip() + "\n")
    except OSError as exc:
        raise PodError(f"This pod could not store the certificates it must trust for its model servers ({exc.__class__.__name__}: {exc}), so it stopped rather than reach a model server it cannot verify. "
                       "Check that the pod's working folder is writable and has room, then try again.") from exc


def _store_trust_file(path: Path, text: str) -> None:
    """Write one trust file privately and atomically; never replace a different file already there."""
    body = text.encode("utf-8")
    if os.path.lexists(path):
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(descriptor, "rb") as handle:
            existing = handle.read(len(body) + 1)
        if existing == body:
            return
        raise PodError(f"A different file is already stored where this pod keeps the certificate {path.stem}, so the pod did not overwrite it and stopped. "
                       "Remove the pod's working folder (a fresh pod starts with none), then try again.")
    descriptor, temporary = tempfile.mkstemp(prefix=".trust-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(body)
        os.chmod(temporary, 0o600)
        os.link(temporary, path)        # fails if a file appeared meanwhile: never overwrites
    finally:
        os.unlink(temporary)


class _Termination:
    """The cluster ends a pod with SIGTERM (a drain, an eviction, preemption, the Job's deadline) and kills it after a grace period.  The worker is the pod's first process, which the
    kernel gives no default action for SIGTERM, so without this the signal is ignored and the only copy of the agent's work dies.  The signal stops the agent as an interrupt: partial work
    is bundled, uploaded and the controller told, inside the grace period."""

    def __init__(self) -> None:
        self.event = threading.Event()
        self._runner: WorkerRunner | None = None
        self._lock = threading.Lock()

    def is_set(self) -> bool:
        return self.event.is_set()

    def trigger(self, *_unused: object) -> None:
        self.event.set()
        with self._lock:
            runner = self._runner
        if runner is not None:
            runner.interrupt()

    def bind(self, runner: WorkerRunner) -> None:
        with self._lock:
            self._runner = runner
        if self.event.is_set():
            runner.interrupt()


def install_signals(termination: _Termination) -> None:
    """SIGTERM and SIGINT end the pod's step the safe way.  (Only the main thread can install handlers; anywhere else this does nothing.)  The handler acts only in this process: a forked
    child (an endpoint probe its parent ends with SIGTERM) gets the signal's default action instead, so it ends at once and never sets this pod's termination."""
    if threading.current_thread() is not threading.main_thread():
        return
    handler = this_process_only(termination.trigger)
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, handler)


def _retry_delay(attempt: int) -> float:
    return min(10.0, 1.0 * (2 ** min(attempt, 4))) * random.uniform(0.6, 1.0)


def pod_report_body(*, tripwire_ok: Any, tripwire_detail: str | None, checked: int, running: str, measured: Mapping[str, Any], self_test: dict[str, Any], config: WorkerConfig | None = None) -> dict[str, Any]:
    """The pod's one report, sent before it is given any input.  ``features`` (RC-P0) lists what this build implements and is left out while the list is empty, so a controller from before RC-P0 still accepts the report; the controller honours it only for the approved image digest."""
    body = {"tripwire": {"ok": bool(tripwire_ok), "detail": (tripwire_detail or "the API address, the name servers and the canaries are all unreachable")[:200], "checked": checked},
            "isolation": {"running": running, "user_namespace": bool(measured.get("user_namespace")), "detail": ("measured in the pod: " + ("a user namespace of its own" if measured.get("user_namespace") else "no user namespace of its own"))[:200],
                          "uid_map": str(measured.get("uid_map") or "")[:200]},
            "self_test": self_test, "worker_version": __version__}
    features = features_of(config, WORKER_FEATURES, pod=True)      # (RC-F2: "folders" only from a memory filesystem, and only once the launch takes the copies)
    if features:
        body["features"] = features
    return body


def run_pod(environ: Mapping[str, str] | None = None, *, seams: PodSeams | None = None) -> int:
    """Redeem the token, prove the pod is cut off and isolated, report, run the one job, end.  The exit code is 0 when the controller has what the job produced."""
    seams = seams or PodSeams()
    real_environment = environ is None
    environ = dict(os.environ if environ is None else environ)
    termination = seams.termination or _Termination()
    if seams.signals:
        install_signals(termination)
    try:
        env = read_environment(environ)
    except PodError as exc:
        seams.say(str(exc))
        return EXIT_REFUSED
    if real_environment:
        os.environ.pop("FORGECOMMAND_POD_TOKEN", None)       # (the token is spent below; no process this one starts is given it)
    environ.pop("FORGECOMMAND_POD_TOKEN", None)
    environ[POD_MODE_ENVIRONMENT] = "1"
    env.root.mkdir(parents=True, mode=0o700, exist_ok=True)
    identity = WorkerIdentity(env.root / "identity")
    waited = 0.0

    def patient(action: Callable[[], Any], what: str) -> Any:
        """Do ``action``, asking again with a growing wait while the controller cannot be reached, is busy, or cannot yet confirm this pod with the cluster, until the cluster's start window for
        this pod is used up (many pods of one cluster arrive from one address at once, and a controller or a cluster API can be slow for a moment)."""
        nonlocal waited
        attempt = 0
        while True:
            try:
                answer = action()
                if not (hasattr(answer, "status") and answer.status in (429, 503)):
                    return answer
                problem = f"the controller said: {answer.error()[1] or answer.status}"
            except ControllerUnreachable as exc:
                answer, problem = None, str(exc)
            delay = _retry_delay(attempt)
            attempt += 1
            if termination.is_set() or waited + delay > env.start_seconds:
                if answer is not None:
                    return answer
                raise ControllerUnreachable(f"{problem} (asked for {int(waited)} seconds)")
            waited += delay
            if seams.pause(delay):
                if answer is not None:
                    return answer
                raise ControllerUnreachable(f"{problem} (stopped waiting)")

    try:
        offered = patient(lambda: fetch_authority(env.host, env.port, server_name=env.server_name), "the controller's authority")
        identity.store_authority(str(offered.get("authority_pem") or ""), env.fingerprint)
        request = identity.make_request()
    except ControllerUnreachable as exc:
        seams.say(f"This pod could not reach the controller: {exc} Nothing was run. Check the cluster's network policy allows the controller's address and port.")
        return EXIT_REFUSED
    except MachineAuthorityError as exc:
        seams.say(f"This pod stopped: {exc} Nothing was run.")
        return EXIT_REFUSED
    anonymous = ControllerClient(env.host, env.port, authority_path=identity.authority_path, server_name=env.server_name)
    try:
        answer = patient(lambda: anonymous.post_json(REDEEM_PATH, {"token": env.token, "certificate_request": request, "pod_name": env.pod_name, "pod_uid": env.pod_uid}), "the credential")
    except ControllerUnreachable as exc:
        seams.say(f"This pod could not reach the controller to redeem its credential: {exc} Nothing was run.")
        return EXIT_REFUSED
    if answer.status != 200:
        code, message = answer.error()
        seams.say(f"The controller did not accept this pod's credential ({code or answer.status}): {message} Nothing was run.")
        return EXIT_REFUSED
    redeemed = answer.json()
    try:
        identity.store_certificate(str(redeemed["certificate_pem"]))
    except MachineAuthorityError as exc:
        seams.say(f"This pod stopped: {exc} Nothing was run.")
        return EXIT_REFUSED
    grant = dict(redeemed["grant"])
    job_id = str(grant["job_id"])

    def job_client() -> ControllerClient:
        return ControllerClient(env.host, env.port, authority_path=identity.authority_path, certificate_path=identity.certificate_path, key_path=identity.key_path, server_name=env.server_name)

    # ---- the tripwire and the isolation, before anything is run
    required = str(redeemed.get("required_isolation") or "")
    mismatch = required != env.isolation
    wait_targets = api_address(environ) + seams.nameservers() + [(str(host), int(port)) for host, port in (redeemed.get("tripwire") or {}).get("canaries") or []] + list(env.canaries)
    tripwire_ok, tripwire_detail = network_isolation(wait_targets, reachable=seams.reachable, wait=seams.tripwire_wait)
    measured = seams.measure_isolation()
    config = _config_from(env, redeemed)
    config.root.mkdir(parents=True, mode=0o700, exist_ok=True)
    store = prepare_pod_snapshot_dir(seams.snapshot_volume)      # (RC-F2: copies go to memory only; a volume that is not a memory filesystem gets nothing and the pod reports no folders)
    if store is not None:
        config = dataclasses.replace(config, snapshot_memory_dir=str(store))
    try:
        write_inference_trust(config.root, redeemed.get("inference_trust"))
    except PodError as exc:
        seams.say(f"{exc} Nothing was run.")
        return EXIT_REFUSED
    running = required if required == "pod-only" else ("sandbox" if measured.get("user_namespace") else "pod-only")
    self_test = pod_self_test(config, running, seams)
    if running == "sandbox" and not all(self_test[name]["ok"] for name in ("sandbox", "network", "read_only_root")):
        running = "pod-only"       # the sandbox cannot start here: weaker than a sandbox cluster was approved for (the controller refuses it)
    report = pod_report_body(tripwire_ok=tripwire_ok, tripwire_detail=tripwire_detail, checked=len(wait_targets), running=running, measured=measured, self_test=self_test, config=config)
    try:
        posted =job_client().post_json(f"/worker/v1/jobs/{job_id}/report", report)
    except ControllerUnreachable as exc:
        seams.say(f"This pod could not reach the controller to report: {exc} Nothing was run.")
        return EXIT_UNSAFE
    if posted.status != 200:
        code, message = posted.error()
        seams.say(f"The controller did not take this pod's report ({code or posted.status}): {message} Nothing was run.")
        return EXIT_UNSAFE
    if mismatch or not tripwire_ok or (required == "sandbox" and running != "sandbox"):
        why = "the pod is not cut off from the network" if not tripwire_ok else "the pod's isolation is weaker than its cluster was approved for" if required == "sandbox" else "the cluster's isolation setting differs from the controller's"
        seams.say(f"This pod stopped without running anything: {why}. {tripwire_detail if not tripwire_ok else ''}".strip())
        return EXIT_UNSAFE
    attestation: PodOnlyAttestation | None = None
    if required == "pod-only":
        try:
            attestation = PodOnlyAttestation.issue(environ=environ, grant=grant, expected=env.isolation)
        except PodOnlyRefused as exc:
            seams.say(str(exc))
            return EXIT_UNSAFE
        seams.say("LOWER TRUST: this pod has no user namespace, so the agent runs without the worker's sandbox; the cluster's network policy is its only network restriction.")
    runner = WorkerRunner(config, quick_self_test=not seams.full_self_test, single=SingleJob(client=job_client, grant=grant), pod_only=attestation)
    runner.contain_processes = seams.contain_processes
    termination.bind(runner)
    # The Job has a deadline the cluster enforces by killing the pod.  The controller says how much of it is left; the pod stops its own agent a safe margin before, so the work done so far
    # is handed over instead of dying with the pod.
    left = redeemed.get("stop_after_seconds")
    timer = None
    if isinstance(left, (int, float)) and left >= 0:
        timer = threading.Timer(float(left), runner.interrupt)
        timer.daemon = True
        timer.start()
    if seams.on_runner is not None:
        seams.on_runner(runner)
    try:
        return runner.run_single()
    finally:
        if timer is not None:
            timer.cancel()


# ---------------------------------------------------------------------------------------------- the probe pod

def _probe_policy(env: PodEnvironment) -> tuple[InferenceNetworkPolicy | None, str]:
    """The policy a step pod's relay would use for the cluster's model servers (the controller's declaration, bound to this pod's folder after its trust files are stored), or why there is none."""
    try:
        env.root.mkdir(parents=True, mode=0o700, exist_ok=True)
        write_inference_trust(env.root, env.probe_targets.get("inference_trust"))
        return InferenceNetworkPolicy.from_body(env.probe_targets.get("inference_network_policy")).bound_to(env.root), ""
    except (ConductorError, OSError) as exc:
        return None, str(exc)[:200]


def _verify_tls(address: str, port: int, policy: InferenceNetworkPolicy | None, problem: str, seams: PodSeams) -> tuple[bool, str]:
    """Whether a verified TLS handshake with a model server succeeds.  The connection is closed at once: no request byte is sent, so the server is never asked anything."""
    if policy is None:
        return False, problem or "the controller sent no certificates to trust"
    try:
        secured = connect_checked(address, port, policy, 3.0, tls=True, connector=seams.connector)
    except (ConductorError, OSError, ValueError) as exc:
        return False, str(exc)[:200]
    try:
        secured.close()
    except OSError:
        pass
    return True, "the server's certificate was verified"


def run_probe(environ: Mapping[str, str] | None = None, *, seams: PodSeams | None = None) -> int:
    """The pod of ``forgecommand cluster check``: with no token, it shows that the controller's listener is reachable (and is the controller it was told to trust), that the model servers
    answer, and that the cluster's API, its name servers and the canary addresses are all unreachable.  The result is one line in the pod's log; the controller judges it."""
    seams = seams or PodSeams()
    environ = dict(os.environ if environ is None else environ)
    try:
        env = read_environment(environ, need_token=False)
    except PodError as exc:
        seams.say(str(exc))
        seams.emit(PROBE_RESULT_MARKER + json.dumps({"error": str(exc)[:300]}))
        return EXIT_REFUSED
    listener = {"reachable": False, "fingerprint_matches": False}
    try:
        offered = fetch_authority(env.host, env.port, server_name=env.server_name)
        listener["reachable"] = True
        from ..machine_ca import fingerprint_of
        listener["fingerprint_matches"] = fingerprint_of(str(offered.get("authority_pem") or "")) == env.fingerprint
    except (ControllerUnreachable, MachineAuthorityError, ConductorError):
        pass
    must_not = [("api", item) for item in api_address(environ)] + [("dns", item) for item in seams.nameservers()] + [("canary", item) for item in env.canaries]
    ok, detail = network_isolation([item for _kind, item in must_not], reachable=seams.reachable, wait=seams.tripwire_wait) if must_not else (False, "no address to test against")
    still_open = []
    if not ok:
        still_open = [{"kind": kind, "target": f"{host}:{port}"} for kind, (host, port) in must_not if seams.reachable(host, port, 1.5)]
    wanted = [item for item in (env.probe_targets.get("models") or []) if isinstance(item, dict) and item.get("address") and isinstance(item.get("port"), int)]
    policy, policy_problem = _probe_policy(env) if any(item.get("tls") is True for item in wanted) else (None, "")
    models = []
    for item in wanted:
        address, port = str(item.get("address")), int(item["port"])
        found: dict[str, Any] = {"name": str(item.get("name")), "reachable": bool(seams.reachable(address, port, 3.0))}
        if item.get("tls") is True:
            found["tls"] = True
            found["verified"], found["reason"] = _verify_tls(address, port, policy, policy_problem, seams)
        models.append(found)
    result = {"listener": listener, "cut_off": bool(ok), "cut_off_detail": detail[:200], "still_reachable": still_open, "checked": len(must_not), "models": models, "pod": {"name": env.pod_name, "uid": env.pod_uid},
              "worker_version": __version__}
    seams.emit(PROBE_RESULT_MARKER + json.dumps(result, sort_keys=True))
    return 0
