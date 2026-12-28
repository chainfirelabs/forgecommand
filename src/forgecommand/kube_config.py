"""The configuration of one Kubernetes cluster, validated and canonical (Stage 18b, D-037, D-045).

A cluster is one machine that runs agents as pods.  Its configuration is versioned and append-only (``cluster_configs``); the digest of a version is what an approval and a passed
check are bound to, so a change makes the cluster undispatchable until it has been checked and has passed its test job again.

Nothing here is a default for any particular cluster, registry, address or model.  Isolation is chosen by the person who adds the cluster; the image must be pinned by digest; the
controller reaches the cluster's API either from inside it (the pod's own service-account files) or from outside (a server address, an authority certificate and a stored key bound
to that address - never a kubeconfig file).  Nothing in a configuration is a secret.

The pods reach the controller and the declared model servers by literal address and port (a network policy cannot name a host, and a pod is given no name lookup), so those are
literal addresses.
"""
from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import math
import re
import ssl
from dataclasses import dataclass, field
from typing import Any, Mapping

from .errors import ConductorError
from .kube_api import NAME_PATTERN, parse_server

SCHEMA_VERSION = "1.0"
ISOLATIONS = ("sandbox", "pod-only")
ACCESS_MODES = ("in-cluster", "outside")
IMAGE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,380}@sha256:[0-9a-f]{64}$")
#: The digest at the end of an image reference or of a pod's reported imageID (``registry/repo@sha256:...``, also with a ``docker-pullable://`` prefix).  A runtime that reports only the id of the
#: image's configuration (``docker://sha256:...``) has no ``@`` and is refused: that id is not the digest the configuration pins.
IMAGE_DIGEST = re.compile(r"@sha256:([0-9a-f]{64})\Z")
PEM_CERTIFICATES = re.compile(r"(?:-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----\s*)+")
QUANTITY = re.compile(r"^[0-9]+(\.[0-9]+)?(m|Ki|Mi|Gi|Ti|k|M|G|T)?$")
ARCHITECTURES = ("x86_64", "aarch64")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
SERVER_NAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
KEY_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
MAX_ENDPOINTS = 8
MAX_CANARIES = 8
_TLS_DIGESTS = ("pin_sha256", "ca_pem_sha256")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_TOP_LEVEL = {"schema_version", "access", "namespace", "image", "architecture", "agent_executable", "resources", "active_deadline_seconds", "start_window_seconds", "work_volume_size",
              "tmp_size", "model_endpoints", "controller", "canaries", "isolation", "pods_reach_listener_unchanged", "insecure_network"}
_UNITS = {"": 1, "m": 0.001, "k": 1000, "M": 1000 ** 2, "G": 1000 ** 3, "T": 1000 ** 4, "Ki": 1024, "Mi": 1024 ** 2, "Gi": 1024 ** 3, "Ti": 1024 ** 4}

EXAMPLE: dict[str, Any] = {
    "schema_version": SCHEMA_VERSION,
    "access": {"mode": "outside", "server": "https://cluster.example.test:6443", "ca_certificate_pem": "-----BEGIN CERTIFICATE-----\nREPLACEWITHTHECLUSTERSAUTHORITYCERTIFICATE\n-----END CERTIFICATE-----\n",
               "key": "example-cluster-token"},
    "namespace": "example-namespace",
    "image": "registry.example.test/forgecommand-worker@sha256:" + "0" * 64,
    "architecture": "x86_64",
    "agent_executable": "/opt/agent/bin/agent",
    "resources": {"requests": {"cpu": "1", "memory": "2Gi"}, "limits": {"cpu": "2", "memory": "4Gi"}},
    "active_deadline_seconds": 3600,
    "start_window_seconds": 300,
    "work_volume_size": "2Gi",
    "tmp_size": "64Mi",
    "model_endpoints": [{"name": "example-model", "address": "10.0.0.20", "port": 8000, "model_identity": "example-provider/example-model", "served_model_id": "example-model"}],
    "controller": {"address": "10.0.0.10", "port": 9443, "server_name": "worker.example.test"},
    "canaries": [{"address": "10.0.0.99", "port": 443}],
    "isolation": "sandbox",
    "insecure_network": True,
}


class ClusterConfigError(ConductorError):
    """A cluster configuration that cannot be used; the words say which part and what to do."""


def _fail(message: str) -> ClusterConfigError:
    return ClusterConfigError(message + " Nothing was changed.")


def quantity_value(text: str) -> float:
    match = QUANTITY.fullmatch(text)
    if match is None:
        raise ValueError(text)
    unit = re.sub(r"^[0-9.]+", "", text)
    return float(text[: len(text) - len(unit)]) * _UNITS[unit]


def _address(value: Any, what: str) -> str:
    if not isinstance(value, str):
        raise _fail(f"{what} must be a literal IP address (for example 10.0.0.10).")
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        raise _fail(f"{what} must be a literal IP address (for example 10.0.0.10): a pod is given no name lookup and a network policy cannot name a host.") from None
    if address.is_unspecified or address.is_multicast:
        raise _fail(f"{what} cannot be an unspecified or multicast address.")
    return str(address)


def _port(value: Any, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise _fail(f"{what} must be a port number from 1 to 65535.")
    return value


def _quantity_map(value: Any, what: str, *, needs_limits: bool) -> dict[str, dict[str, str]]:
    if not isinstance(value, Mapping) or set(value) - {"requests", "limits"}:
        raise _fail(f"{what} must have only requests and limits.")
    out: dict[str, dict[str, str]] = {}
    for section in ("requests", "limits"):
        items = value.get(section, {})
        if not isinstance(items, Mapping) or len(items) > 8:
            raise _fail(f"{what}.{section} must be a small map of resource names to quantities.")
        out[section] = {}
        for name, quantity in items.items():
            if not isinstance(name, str) or re.fullmatch(r"[a-z0-9][a-z0-9./-]{0,62}", name) is None or not isinstance(quantity, str) or QUANTITY.fullmatch(quantity) is None:
                raise _fail(f"{what}.{section} has a quantity this controller does not understand ({str(name)[:40]!r}: {str(quantity)[:20]!r}). Write quantities like 500m, 2 or 4Gi.")
            out[section][name] = quantity
    if needs_limits and not out["limits"].get("cpu") or needs_limits and not out["limits"].get("memory"):
        raise _fail(f"{what} must set a cpu limit and a memory limit, so a pod cannot use unbounded memory or processor time.")
    return out


@dataclass(frozen=True)
class ModelEndpoint:
    name: str
    address: str
    port: int
    model_identity: str
    served_model_id: str
    context_capacity: int = 65536
    max_output_tokens: int = 8192
    supports_developer_role: bool = False
    supports_multiple_system_messages: bool = False
    #: ``None`` for a plain-HTTP endpoint; otherwise ``{"pin_sha256" | "ca_pem_sha256": HEX, "certificate_pem": PEM}`` (public material, validated at parse).
    tls: Mapping[str, str] | None = None

    @property
    def url(self) -> str:
        host = f"[{self.address}]" if ":" in self.address else self.address
        return f"{'https' if self.tls else 'http'}://{host}:{self.port}"

    @property
    def trust_digest(self) -> str | None:
        """The digest of the one certificate this endpoint's TLS trusts (a leaf pin or an authority), or ``None`` for a plain endpoint."""
        if not self.tls:
            return None
        return self.tls.get("pin_sha256") or self.tls.get("ca_pem_sha256")

    def public(self) -> dict[str, Any]:
        return {"name": self.name, "address": self.address, "port": self.port, "model_identity": self.model_identity, "served_model_id": self.served_model_id,
                "context_capacity": self.context_capacity, "max_output_tokens": self.max_output_tokens, "supports_developer_role": self.supports_developer_role,
                "supports_multiple_system_messages": self.supports_multiple_system_messages, **({"tls": dict(self.tls)} if self.tls else {})}


@dataclass(frozen=True)
class ClusterConfig:
    body: dict[str, Any]
    endpoints: tuple[ModelEndpoint, ...] = field(default_factory=tuple)

    # ---- the facts, by name
    @property
    def access(self) -> dict[str, Any]:
        return self.body["access"]

    @property
    def namespace(self) -> str:
        return self.body["namespace"]

    @property
    def image(self) -> str:
        return self.body["image"]

    @property
    def image_digest(self) -> str:
        return IMAGE_DIGEST.search(self.body["image"]).group(1)  # type: ignore[union-attr]

    @property
    def isolation(self) -> str:
        return self.body["isolation"]

    @property
    def pods_reach_listener_unchanged(self) -> bool:
        """True when the cluster's network does not change the source address of a pod's traffic to the controller, so the controller may require that a pod's connection comes from the
        address the cluster gave that pod.  Off unless the operator says so (a cluster that translates addresses would otherwise never start a step)."""
        return bool(self.body.get("pods_reach_listener_unchanged", False))

    @property
    def insecure_network(self) -> bool:
        """The cluster's off switch for plain HTTP.  Absent means true (every configuration stored before this key existed keeps working); false requires every endpoint to have ``tls``."""
        return bool(self.body.get("insecure_network", True))

    def trust_material(self) -> list[dict[str, str]]:
        """The public certificates the pods must trust, one ``{"sha256", "pem"}`` per distinct digest, ordered by digest."""
        found: dict[str, str] = {}
        for item in self.endpoints:
            if item.tls:
                found.setdefault(item.trust_digest or "", item.tls["certificate_pem"])
        return [{"sha256": digest, "pem": found[digest]} for digest in sorted(found)]

    @property
    def controller(self) -> dict[str, Any]:
        return self.body["controller"]

    @property
    def canaries(self) -> list[dict[str, Any]]:
        return list(self.body.get("canaries") or [])

    @property
    def active_deadline_seconds(self) -> int:
        return int(self.body["active_deadline_seconds"])

    @property
    def start_window_seconds(self) -> int:
        return int(self.body["start_window_seconds"])

    @property
    def digest(self) -> str:
        return config_digest(self.body)

    def facts(self) -> dict[str, Any]:
        """What the controller records as this cluster's facts: the processor and memory of one pod's limits, and the architecture it was configured for."""
        limits = self.body["resources"]["limits"]
        cpu = quantity_value(limits["cpu"])
        memory = quantity_value(limits["memory"])
        return {"os": "linux", "arch": self.body["architecture"], "cpu_cores": max(1, min(4096, math.ceil(cpu))), "memory_mib": max(64, min(67108864, int(memory // (1024 ** 2)))),
                "gpu_count": 0, "worker_version": "", "hostname_label": "kubernetes", "toolchains": []}

    def inference_policy(self) -> dict[str, Any]:
        """The declaration of private model targets a pod's agent may reach (D-021): exactly the endpoints this cluster declares.
        An endpoint with ``tls`` is reached only over https with its pinned certificate verified.  Plain-HTTP permission (``allow_plain_http``, the acknowledgement and
        ``insecure_network``) is emitted only when at least one endpoint is plain; a configuration whose endpoints all have ``tls`` carries none."""
        ordered = sorted(self.endpoints, key=lambda item: item.name)
        targets = sorted({item.address for item in ordered})
        policy: dict[str, Any] = {"private_targets": targets}
        plain = sorted({item.address for item in ordered if not item.tls})
        if plain:
            statement = f"cluster model servers {','.join(plain)} declared in the cluster configuration"
            policy.update({"allow_plain_http": True, "acknowledgement": hashlib.sha256(statement.encode()).hexdigest(), "insecure_network": True})
        tls = [{"address": item.address, "port": item.port, "mode": "pinned", **{key: item.tls[key] for key in _TLS_DIGESTS if key in item.tls}}
               for item in ordered if item.tls]
        if tls:
            policy["tls"] = tls
        return policy

    def public(self) -> dict[str, Any]:
        return json.loads(json.dumps(self.body))

    def describe_access(self) -> str:
        access = self.access
        return "from inside the cluster (the controller's own service account)" if access["mode"] == "in-cluster" else f"from outside at {access['server']} with the stored key {access['key']}"


def canonical_bytes(body: Mapping[str, Any]) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def config_digest(body: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_bytes(body)).hexdigest()


def _plain_address(value: Any) -> Any:
    """An address with an IPv4-mapped IPv6 form reduced to its IPv4 address, so both sides of a comparison are in one form."""
    return value.ipv4_mapped if getattr(value, "ipv4_mapped", None) else value


def _tls_block(item: Mapping[str, Any], name: str, address: str, *, submitted: bool) -> dict[str, str]:
    """One endpoint's ``tls`` setting, checked (public material only).  Expiry and the leaf's IP-SAN check are made only when ``submitted`` (a new version being added), never when a
    stored version is read back, so a certificate that expires later cannot make a stored version unreadable."""
    who = f"Model endpoint {name!r}"
    raw = item["tls"]
    if not isinstance(raw, Mapping):
        raise _fail(f"{who}: tls must be an object with certificate_pem and exactly one of pin_sha256 or ca_pem_sha256.")
    if raw.get("mode") == "machine":
        raise _fail(f"{who}: tls mode machine is not allowed in a cluster configuration (a pod holds no controller client certificate, and a model host is not a pod). "
                    "Remove mode and pin the server's certificate with pin_sha256 and certificate_pem.")
    unknown = sorted(str(key) for key in set(raw) - {*_TLS_DIGESTS, "certificate_pem"})
    if unknown:
        raise _fail(f"{who}: tls has a setting this controller does not know ({unknown[0][:40]}). Use only certificate_pem and one of pin_sha256 or ca_pem_sha256.")
    present = [key for key in _TLS_DIGESTS if key in raw]
    if len(present) != 1:
        raise _fail(f"{who}: tls must have exactly one of pin_sha256 (the server's own certificate) or ca_pem_sha256 (an authority certificate you obtained from the server's side), "
                    + ("not both." if present else "and has neither."))
    kind = present[0]
    digest = raw[kind]
    if not isinstance(digest, str) or _HEX64.fullmatch(digest) is None:
        raise _fail(f"{who}: tls {kind} must be 64 lowercase hex characters (the sha256 of the certificate's DER bytes).")
    pem = raw.get("certificate_pem")
    if not isinstance(pem, str) or not pem.strip() or len(pem) > 20000:
        raise _fail(f"{who}: tls certificate_pem must be the pinned certificate in PEM form (public material; nothing else).")
    if "PRIVATE KEY" in pem or pem.count("-----BEGIN") != 1 or pem.count("-----BEGIN CERTIFICATE-----") != 1 or PEM_CERTIFICATES.fullmatch(pem.strip()) is None:
        raise _fail(f"{who}: tls certificate_pem must hold exactly one certificate block and nothing else, and never a private key. Paste only the certificate.")
    try:
        der = ssl.PEM_cert_to_DER_cert(pem.strip())
    except ValueError:
        raise _fail(f"{who}: tls certificate_pem is not a readable certificate. Paste the certificate in PEM form.") from None
    if hashlib.sha256(der).hexdigest() != digest:
        raise _fail(f"{who}: the certificate in tls certificate_pem does not match {kind}. Set {kind} to the sha256 of that certificate's DER bytes, or paste the certificate it names.")
    if submitted:
        try:
            text, _starts, expires = read_pinned_certificate(der)
        except ClusterConfigError:
            raise _fail(f"{who}: the pinned certificate could not be read with the OpenSSL tool, so its expiry and address cannot be checked. "
                        "Check that OpenSSL works (run `openssl version`) and that certificate_pem is a valid certificate.") from None
        if expires <= datetime.datetime.now(datetime.timezone.utc):
            raise _fail(f"{who}: the pinned certificate expired on {expires.date().isoformat()}. Pin the server's current certificate (a pod could never verify this one).")
        if kind == "pin_sha256":
            names = []
            if "Subject Alternative Name" in text:
                for part in text.split("Subject Alternative Name:", 1)[1].replace("\n", " ").split(","):
                    part = part.strip()
                    if part.startswith("IP Address:"):
                        try:
                            names.append(_plain_address(ipaddress.ip_address(part[len("IP Address:"):].strip())))
                        except ValueError:
                            continue
            if _plain_address(ipaddress.ip_address(address)) not in names:
                raise _fail(f"{who}: the pinned certificate does not name {address} as an IP address in its subject alternative names, so a pod could never verify the server. "
                            "Pin a certificate issued for that address.")
    return {kind: digest, "certificate_pem": pem}


def read_pinned_certificate(der: bytes) -> tuple[str, datetime.datetime, datetime.datetime]:
    """(OpenSSL's text for the subject alternative names, not-before, not-after) of one certificate.  The one reader of a pinned certificate's dates, used when a configuration is
    submitted and again when a pod redeems; raises ``ClusterConfigError`` when the OpenSSL tool cannot read it."""
    from .machine_ca import MachineAuthorityError, parse_openssl_date, run_openssl
    try:
        done = run_openssl(["x509", "-inform", "DER", "-noout", "-startdate", "-enddate", "-ext", "subjectAltName"], der)
        text = done.stdout.decode("utf-8", "replace")
        if done.returncode != 0:
            raise MachineAuthorityError("openssl did not read the certificate")
        lines = text.splitlines()
        starts = parse_openssl_date(next(line for line in lines if line.startswith("notBefore=")))
        expires = parse_openssl_date(next(line for line in lines if line.startswith("notAfter=")))
    except (MachineAuthorityError, StopIteration):
        raise ClusterConfigError("The pinned certificate could not be read with the OpenSSL tool.") from None
    return text, starts, expires


def parse_config(value: Any, *, submitted: bool = False) -> ClusterConfig:
    """Validate a cluster configuration and return it in canonical form, or raise a plain ``ClusterConfigError``.

    ``submitted`` is True only for a new version being added or changed (``load_config_text``): it also checks that a pinned certificate has not expired and, for a leaf pin, names the
    endpoint's address, and that a configuration with any plain endpoint says ``insecure_network: true``.  A stored version is read back without those (its digest is unchanged)."""
    if not isinstance(value, Mapping):
        raise _fail("A cluster configuration is a JSON object. Print an example with `forgecommand cluster example`.")
    unknown = sorted(str(key) for key in set(value) - _TOP_LEVEL)
    if unknown:
        raise _fail(f"The configuration has a setting this controller does not know: {unknown[0][:60]}. Print an example with `forgecommand cluster example`.")
    if value.get("schema_version", SCHEMA_VERSION) != SCHEMA_VERSION:
        raise _fail(f"The configuration must have schema_version {SCHEMA_VERSION!r}.")
    # ---- how the controller reaches the cluster's API
    access = value.get("access")
    if not isinstance(access, Mapping) or access.get("mode") not in ACCESS_MODES:
        raise _fail("access.mode must be in-cluster (the controller runs inside the cluster) or outside (the controller reaches the cluster's API by its address).")
    if access["mode"] == "in-cluster":
        if set(access) - {"mode"}:
            raise _fail("access in-cluster takes no other settings: the controller uses its own service account files.")
        clean_access: dict[str, Any] = {"mode": "in-cluster"}
    else:
        if set(access) - {"mode", "server", "ca_certificate_pem", "key"}:
            raise _fail("access outside takes only server, ca_certificate_pem and key (never a kubeconfig file).")
        server, pem, key = access.get("server"), access.get("ca_certificate_pem"), access.get("key")
        if not isinstance(server, str):
            raise _fail("access.server must be the API's address, like https://cluster.example.test:6443.")
        try:
            api_host, _api_port = parse_server(server)
        except ConductorError as exc:
            raise _fail(str(exc) + ".") from None
        try:
            ipaddress.ip_address(api_host)
        except ValueError:
            pass
        else:
            raise _fail("access.server must name the API by its host name, not by an address: the stored key holding its token is bound to a host name (a key is never bound to an address).")
        if not isinstance(pem, str) or len(pem) > 20000 or PEM_CERTIFICATES.fullmatch(pem.strip()) is None:
            raise _fail("access.ca_certificate_pem must be the cluster's authority certificate in PEM form: certificate blocks only, with no other text and never a private key.")
        if not isinstance(key, str) or KEY_NAME.fullmatch(key) is None:
            raise _fail("access.key must be the name of a stored key holding the API token (for example `forgecommand secrets add example-cluster-token --source encrypted --host cluster.example.test`, with the API's own host name).")
        clean_access = {"mode": "outside", "server": server.strip().rstrip("/"), "ca_certificate_pem": pem, "key": key}
    # ---- where, and what runs
    namespace = value.get("namespace")
    if not isinstance(namespace, str) or NAME_PATTERN.fullmatch(namespace) is None:
        raise _fail("namespace must be the name of the namespace the pods run in (lower-case letters, digits and dashes).")
    image = value.get("image")
    if not isinstance(image, str) or "@sha256:" not in image:
        raise _fail("image must be pinned by its digest, like registry.example.test/forgecommand-worker@sha256:<64 hex digits>. A tag can change under the controller; a digest cannot.")
    if IMAGE_PATTERN.fullmatch(image) is None or len(image) > 400:
        raise _fail("image is not a valid image reference with a sha256 digest, like registry.example.test/forgecommand-worker@sha256:<64 hex digits>.")
    architecture = value.get("architecture")
    if architecture not in ARCHITECTURES:
        raise _fail(f"architecture must be one of {', '.join(ARCHITECTURES)}: the processor the image is built for.")
    executable = value.get("agent_executable")
    if not isinstance(executable, str) or not executable.startswith("/") or ".." in executable.split("/") or len(executable) > 300 or re.search(r"[\s\x00-\x1f]", executable):
        raise _fail("agent_executable must be the absolute path of the agent program inside the image.")
    resources = _quantity_map(value.get("resources"), "resources", needs_limits=True)
    deadline = value.get("active_deadline_seconds", 3600)
    if isinstance(deadline, bool) or not isinstance(deadline, int) or not 300 <= deadline <= 86_400:
        raise _fail("active_deadline_seconds (the most time a pod may run) must be a whole number between 300 and 86400.")
    window = value.get("start_window_seconds", 300)
    if isinstance(window, bool) or not isinstance(window, int) or not 60 <= window <= 1800:
        raise _fail("start_window_seconds (how long a pod has to start and report in) must be a whole number between 60 and 1800.")
    sizes = {}
    for key, default in (("work_volume_size", "2Gi"), ("tmp_size", "64Mi")):
        size = value.get(key, default)
        if not isinstance(size, str) or QUANTITY.fullmatch(size) is None:
            raise _fail(f"{key} must be a size like 2Gi or 64Mi.")
        sizes[key] = size
    isolation = value.get("isolation")
    if isolation not in ISOLATIONS:
        raise _fail("isolation must be sandbox (the pod gets its own user namespace and the agent runs in the worker's sandbox) or pod-only (the pod cannot give a user namespace: "
                    "a lower trust level, shown everywhere, that only an administrator approves).")
    # ---- the model servers and the controller the pods may reach
    declared = value.get("model_endpoints")
    if not isinstance(declared, list) or not 1 <= len(declared) <= MAX_ENDPOINTS:
        raise _fail(f"model_endpoints must list 1 to {MAX_ENDPOINTS} model servers the pods may reach (name, address, port, model_identity, served_model_id).")
    endpoints: list[ModelEndpoint] = []
    allowed = {"name", "address", "port", "model_identity", "served_model_id", "context_capacity", "max_output_tokens", "supports_developer_role", "supports_multiple_system_messages", "tls"}
    for item in declared:
        if not isinstance(item, Mapping) or set(item) - allowed or {"name", "address", "port", "model_identity", "served_model_id"} - set(item):
            raise _fail("each model endpoint needs name, address, port, model_identity and served_model_id (and may set context_capacity, max_output_tokens and the two support flags).")
        if not isinstance(item["name"], str) or NAME.fullmatch(item["name"]) is None:
            raise _fail("a model endpoint name is letters, digits and . _ : @ - (at most 128 characters).")
        for key in ("model_identity", "served_model_id"):
            if not isinstance(item[key], str) or not item[key].strip() or len(item[key]) > 200:
                raise _fail(f"a model endpoint's {key} must be short text.")
        port = _port(item["port"], "a model endpoint's port")
        address = _address(item["address"], "a model endpoint's address")
        if port < 1024:
            raise _fail("a model endpoint's port must be 1024 or higher, because the agent's sandbox relay cannot listen below that.")
        extras: dict[str, Any] = {}
        for key in ("context_capacity", "max_output_tokens"):
            if key in item:
                if isinstance(item[key], bool) or not isinstance(item[key], int) or not 1 <= item[key] <= 100_000_000:
                    raise _fail(f"a model endpoint's {key} must be a positive whole number.")
                extras[key] = item[key]
        for key in ("supports_developer_role", "supports_multiple_system_messages"):
            if key in item:
                if not isinstance(item[key], bool):
                    raise _fail(f"a model endpoint's {key} must be true or false.")
                extras[key] = item[key]
        if "tls" in item:
            extras["tls"] = _tls_block(item, item["name"], address, submitted=submitted)
        endpoints.append(ModelEndpoint(item["name"], address, port, item["model_identity"], item["served_model_id"], **extras))
    if len({item.name for item in endpoints}) != len(endpoints):
        raise _fail("each model endpoint needs its own name.")
    for item in endpoints:   # a TLS endpoint owns its socket: one trust decision per address and port
        if item.tls and any(other is not item and (other.address, other.port) == (item.address, item.port) for other in endpoints):
            raise _fail(f"Model endpoint {item.name!r} uses https at {item.address}:{item.port}, which another model endpoint also uses. A TLS endpoint's address and port must be its own: "
                        "give each its own port, or remove the duplicate.")
    insecure = value.get("insecure_network")
    if insecure is not None and not isinstance(insecure, bool):
        raise _fail("insecure_network must be true or false.")
    plain = [item.name for item in endpoints if not item.tls]
    if plain and insecure is False:
        raise _fail(f"insecure_network is false, but these model endpoints have no tls: {', '.join(sorted(plain))}. Fix either way: add tls (certificate_pem and pin_sha256) to each, "
                    "or set insecure_network to true to knowingly allow plain, unencrypted HTTP.")
    if plain and insecure is None and submitted:
        raise _fail(f"These model endpoints have no tls, so their traffic would be plain, unencrypted HTTP: {', '.join(sorted(plain))}. State the choice: add tls "
                    "(certificate_pem and pin_sha256) to each, or set insecure_network to true to knowingly allow plain HTTP.")
    controller = value.get("controller")
    if not isinstance(controller, Mapping) or set(controller) != {"address", "port", "server_name"}:
        raise _fail("controller must give the address, port and server_name the pods use to reach the controller's worker listener.")
    name = controller["server_name"]
    if not isinstance(name, str) or SERVER_NAME.fullmatch(name) is None:
        raise _fail("controller.server_name must be the name in the worker listener's certificate (for example worker.example.test).")
    clean_controller = {"address": _address(controller["address"], "controller.address"), "port": _port(controller["port"], "controller.port"), "server_name": name}
    canaries = value.get("canaries", [])
    if not isinstance(canaries, list) or len(canaries) > MAX_CANARIES:
        raise _fail(f"canaries must be a list of at most {MAX_CANARIES} addresses a pod must not be able to reach.")
    clean_canaries = []
    for item in canaries:
        if not isinstance(item, Mapping) or set(item) != {"address", "port"}:
            raise _fail("each canary is an address and a port a pod must not be able to reach.")
        clean_canaries.append({"address": _address(item["address"], "a canary's address"), "port": _port(item["port"], "a canary's port")})
    body = {
        "schema_version": SCHEMA_VERSION, "access": clean_access, "namespace": namespace, "image": image, "architecture": architecture, "agent_executable": executable,
        "resources": resources, "active_deadline_seconds": deadline, "start_window_seconds": window, "work_volume_size": sizes["work_volume_size"], "tmp_size": sizes["tmp_size"],
        "model_endpoints": [item.public() for item in sorted(endpoints, key=lambda entry: entry.name)], "controller": clean_controller, "canaries": clean_canaries, "isolation": isolation,
    }
    try:   # the agent reaches a model server only at a private address, declared the way the controller's own inference policy is (D-021)
        from .inference_policy import InferenceNetworkPolicy
        InferenceNetworkPolicy.from_body(ClusterConfig(body=body, endpoints=tuple(endpoints)).inference_policy())
    except ConductorError as exc:
        raise _fail("A model server must be at a private address (10.x.x.x, 172.16-31.x.x or 192.168.x.x): " + str(exc)[:200]) from None
    unchanged = value.get("pods_reach_listener_unchanged", False)
    if not isinstance(unchanged, bool):
        raise _fail("pods_reach_listener_unchanged must be true or false (true only when the cluster's network does not change the address a pod's traffic to the controller comes from).")
    if unchanged:
        body["pods_reach_listener_unchanged"] = True
    if insecure is not None:
        body["insecure_network"] = insecure
    if len(canonical_bytes(body)) > 30_000:
        raise _fail("The configuration is larger than the controller keeps.")
    return ClusterConfig(body=body, endpoints=tuple(sorted(endpoints, key=lambda entry: entry.name)))


def load_config_text(text: str) -> ClusterConfig:
    try:
        return parse_config(json.loads(text), submitted=True)
    except json.JSONDecodeError as exc:
        raise _fail(f"The configuration is not valid JSON ({exc.msg}, line {exc.lineno}).") from None


def from_stored(config_json: str) -> ClusterConfig:
    """A stored version, read back (it was validated when it was stored; this checks it again and is exact)."""
    return parse_config(json.loads(config_json))


def image_digest_of(image_id: str | None) -> str | None:
    """The sha256 digest inside a pod's reported imageID (``registry/repo@sha256:...`` or ``docker-pullable://registry/repo@sha256:...``), or ``None``."""
    if not isinstance(image_id, str):
        return None
    found = IMAGE_DIGEST.search(image_id)
    return found.group(1) if found else None
