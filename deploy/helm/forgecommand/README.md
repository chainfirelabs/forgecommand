# ForgeCommand Helm Chart

Deploy ForgeCommand controller as a single-replica StatefulSet on Kubernetes, with durable SQLite state on a persistent volume.

## What This Chart Deploys

- **StatefulSet** with one replica (SQLite has a single writer; scaling is not supported)
- **PersistentVolumeClaim** for controller state and backups
- **ServiceAccount** with no cluster-API access or token mounting (by default)
- **NetworkPolicy** denying inbound traffic by default
- **Optional CronJob** for automated backup
- **Optional Job** for restoring from backup
- **Optional Service** for the authenticated listener (read and intents only, bearer tokens)
- **Optional Job fallback** for controller-owned checks (`verification.jobFallback.enabled`): a dedicated ServiceAccount, a namespaced Role and RoleBinding, and a deny-all NetworkPolicy for the check pods
- **Optional worker listener** (`workerListener.enabled`): the `FORGECOMMAND_WORKER_LISTEN`, `FORGECOMMAND_WORKER_NAMES` (and, with `bindAllInterfaces`, `FORGECOMMAND_WORKER_ALLOW_UNSPECIFIED_BIND`) variables the image entrypoint turns into the `--worker-*` flags on `serve`, a Service for the worker port, and an ingress rule for that port in the controller's NetworkPolicy. No Ingress, ever: the listener is mutual TLS and is never proxied
- **Optional agents as Kubernetes pods** (`kubernetesWorkers.enabled`): a namespaced Role and RoleBinding with exactly the permissions `forgecommand cluster rbac --print` lists, in the namespace the worker pods run in. The worker pods' NetworkPolicy is **not** rendered here (see below)

All pods run non-root (UID 10001), read-only root filesystem, no capabilities, and with the default seccomp profile. By default there are no RBAC roles (only the opt-in Job fallback adds a namespaced one), no service-account token, and no secrets created by the chart (you provide existing Secrets for credentials; the listener needs none).

## Current Limitations

Current limits and how to work with them (the wider list is in [Known limitations](../../../docs/LIMITATIONS.md)):

**Inference endpoints:** by default every model server URL must be loopback HTTP (a sidecar in the same pod). To use a model server elsewhere in the cluster or network, declare it under `inference_network_policy` in the controller configuration (see `docs/platform-endpoints.md`, "Declared private inference targets"), and allow it in `networkPolicy.egress` when egress is restricted. The policy a cluster configuration gives agent pods can reach a model server over verified HTTPS when its endpoint has a `tls` entry. Plain HTTP is controlled only by the top-level `insecure_network` key in the cluster configuration, not by a chart value; it is absent (on) in existing configurations, so set `"insecure_network": false` once every endpoint has `tls`. Prompts and code to plain-HTTP servers are unencrypted, and the servers are not authenticated.

**Check sandbox:** With default values the controller pod cannot start the bubblewrap sandbox, so controller-owned checks fail closed: changed work cannot be verified. Turn on the Job fallback (`verification.jobFallback.enabled=true`) or, on a cluster that supports it, the pod profile (`security.checkSandbox.profile`); see the two sections of the values reference below. `forgecommand doctor` reports which path is active.

**Scaling:** One replica only. Kubernetes support is not high availability. The SQLite controller has a single writer; true HA requires a new durable state architecture.

**Testing:** Kubernetes paths have been tested only in a throwaway `kind` cluster, not on production Kubernetes clusters.

## Prerequisites

- Kubernetes 1.27 or later
- `kubectl` and `helm` CLIs (for install and access)
- A storage class with `ReadWriteOnce` support and stable volume lifecycle (required for the controller state)
- Existing Secrets if you enable credential mounts (the authenticated listener needs none):
  - **Credentials** (one Secret per configured credential): each mounted at `/var/run/secrets/forgecommand/credentials/<name>`

The chart does not create Secrets. Operator creates and manages them separately.

## Quick Start

Create a namespace, install the chart with default values (port-forward access, no listener), and verify the pod is ready:

```bash
NAMESPACE=forgecommand
kubectl create namespace "$NAMESPACE"

helm install forgecommand ./deploy/helm/forgecommand \
  --namespace "$NAMESPACE" \
  --set image.repository=forgecommand \
  --set image.tag=1.0.0 \
  --set image.digest=sha256:DIGEST_YOU_TESTED_AND_APPROVED

# Wait for the controller to be ready
kubectl -n "$NAMESPACE" rollout status statefulset/forgecommand --timeout=5m

# Access the dashboard through port-forward
kubectl -n "$NAMESPACE" port-forward pod/forgecommand-0 8765:8765
# Open http://127.0.0.1:8765
```

See [Install on Kubernetes](../../../docs/guides/install-kubernetes.md) for the full setup, first-time initialization, upgrade, backup/restore, and troubleshooting.

## Chart Values Reference

### Top-Level Configuration

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `replicaCount` | integer | 1 | **Fixed at 1.** SQLite has a single writer. Do not change. |
| `nameOverride` | string | `""` | Override the chart name in the release name |
| `fullnameOverride` | string | `""` | Override the full release name for all resources |

### Image

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `image.registry` | string | `""` | Private registry hostname (for example `registry.example.test`). Empty uses the repository as written. Must match the pattern `^[a-zA-Z0-9.:/_-]*$` |
| `image.repository` | string | `forgecommand` | Image repository name. May start with a registry host and an optional port, for example `registry.example.test:5000/forgecommand`; the rest is lowercase letters, digits, dots, underscores, slashes and hyphens, starting with a letter or digit. It never holds a tag or a digest (use `image.tag` and `image.digest`): `forgecommand:1.2` and `forgecommand@sha256:...` are refused. Required. |
| `image.tag` | string | `""` | Image tag. Defaults to the chart appVersion if unset. Format: `[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}` (up to 128 characters) |
| `image.digest` | string | `""` | **Strongly recommended:** Pin the exact image with `sha256:HEXDIGEST` (64 hex characters). Without this, the image is resolved from a tag, which can be moved to different content. Print the digest with `docker inspect` or `skopeo inspect` after testing the image. The nodes must pull the image from a registry: an image brought into `kind` with `kind load` cannot be pinned (the pod fails with `ErrImageNeverPull` under `pullPolicy: Never`), so leave this unset for it. **Required when `verification.jobFallback.enabled` is true** (or set `verification.jobFallback.image` with `@sha256:`): the check Jobs run only a digest-pinned image. |
| `image.pullPolicy` | string | `IfNotPresent` | Image pull policy: `Always`, `IfNotPresent`, or `Never` |
| `imagePullSecrets` | array | `[]` | List of Secrets for pulling from a private registry. Format: `[{name: my-registry-secret}]` |

### Pod Configuration

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `podAnnotations` | object | `{}` | Annotations for the pod (for example, sidecar injection hints) |
| `podLabels` | object | `{}` | Labels for the pod (in addition to standard labels) |
| `nodeSelector` | object | `{}` | Node selector to pin pods to specific nodes |
| `tolerations` | array | `[]` | Node tolerations for pod scheduling |

### Resources

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `resources.requests.cpu` | string | `250m` | CPU request (minimum reserved) |
| `resources.requests.memory` | string | `512Mi` | Memory request (minimum reserved) |
| `resources.limits.memory` | string | `2Gi` | Memory limit (hard cap) |

### Persistent State

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `persistence.size` | string | `10Gi` | Size of the state claim. Increase if backups or task state grow large. Must match `^[0-9]+(\.[0-9]+)?(Ki\|Mi\|Gi\|Ti)$` (for example `10Gi`, `50Gi`) |
| `persistence.storageClassName` | string | `""` | Storage class name. Empty uses the cluster default. The claim must support `ReadWriteOnce` and stable volume lifecycle. |
| `persistence.accessModes` | array | `["ReadWriteOnce"]` | **Fixed at `ReadWriteOnce`.** SQLite requires exclusive access from one pod. Do not change. |

### Migration and Schema Upgrade

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `migration.mode` | string | `upgrade-apply` | Init container mode: `upgrade-apply` (recommended) or `migrate-with-backup` (legacy, still accepted). |
| `migration.planDigest` | string | `""` | **Required if upgrading an existing database.** Run `forgecommand upgrade plan` with the new image against the old volume, and pass the plan digest here. Omit for a fresh volume. Format: 64 hexadecimal characters. |
| `migration.forceQuiesce` | bool | `false` | A schema-changing upgrade refuses unless the controller was paused and drained before it stopped (`forgecommand pause`, `forgecommand workers drain`). `true` skips that check and **can cut off running work**; use it only when no controller could be paused (it was not running) or you know nothing is in flight. |

### Authenticated Listener (Optional)

There are two ways to open the listener, because a non-loopback listener needs TLS: set `web_tls` in the controller's configuration (the controller terminates TLS itself), or set `listener.allowPlainHttp=true` when an Ingress or proxy terminates TLS in front of it. With neither, the listener is closed.

When enabled, the controller exposes a separate HTTP listener for remote access via bearer tokens. Disabled by default: reach the controller through `kubectl port-forward`.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `listener.enabled` | boolean | `false` | Enable the authenticated listener. The listener starts once the first access token is issued; until then nothing is bound. |
| `listener.port` | integer | `8766` | Port the listener binds inside the pod. Must be in range 1024–65535. |
| `listener.allowPlainHttp` | boolean | `false` | The explicit plain-HTTP opt-in, for a listener whose TLS an Ingress or proxy in front of it ends. `true` sets `FORGECOMMAND_API_ALLOW_PLAIN_HTTP=1` on the controller container (never the `--api-allow-plain-http` flag). `false`: neither, so a listener that is not on the loopback comes up closed (refused at the bind; the controller keeps running) until `web_tls` is set. |
| `listener.allowOrigins` | array | `[]` | CORS origins to allow (for example `["https://ops.example.test"]`). Each must be exactly `scheme://host[:port]` (for example `https://ops.example.test`, no paths or `*`). |
| `listener.allowHosts` | array | `[]` | Extra `Host` values the listener accepts, each passed as `--api-allow-host`. The listener refuses a Host that does not name its own address and port, so reaching it through `kubectl port-forward` on another local port needs that value, for example `["localhost:18766"]`, and an Ingress that ends TLS in front of a plain-HTTP listener (`listener.allowPlainHttp=true`) needs the public host name it serves, for example `["forgecommand.example.com"]`: without it every request through the Ingress is refused. `forgecommand setup kubernetes --resume` asks for that name whenever the release takes plain HTTP and has none, and sets it. Each item is `host:port` or a bare `host` (the scheme's default port); no scheme, path, spaces or `*`. |
| `listener.service.type` | string | `ClusterIP` | **Fixed at `ClusterIP`.** Service type for the listener. |
| `listener.tokenStore.*` | object | | **Ignored; no longer needed.** Still accepted so an upgrade with `--reuse-values` from an older release validates. |

### Credentials

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `credentials` | array | `[]` | List of existing Secrets holding credential profiles. Each Secret is mounted read-only. Format: `[{name: github, existingSecret: forgecommand-github}]` where `name` becomes the directory name (lowercase alphanumerics and hyphens, 52 chars max) and `existingSecret` is the Secret name in the same namespace. |

### Mounted documents (optional)

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `docs.extraSource.enabled` | boolean | `false` | Mount a read-only folder of Markdown files from an existing claim; the next documents sync loads them as documents whose origin and author are `mounted`. |
| `docs.extraSource.existingClaim` | string | `""` | **Required when enabled.** An existing PersistentVolumeClaim in the release namespace. Use a claim, not a ConfigMap: a ConfigMap volume projects links, which the controller never follows. |
| `docs.extraSource.mountPath` | string | `/var/lib/forgecommand-docs-extra` | Where the claim is mounted (read-only) and what `FORGECOMMAND_DOCS_EXTRA_DIR` is set to. Must not be `/tmp` or inside `/var/lib/forgecommand`. |

### Trusting a private certificate authority (optional)

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `trust.extraCertificates.existingSecret` | string | `""` | Name of an existing Secret in the release namespace that holds the public certificate (PEM text) of one more certificate authority. Empty (the default) adds nothing: the controller trusts only the authorities the image carries. The chart never creates this Secret. When set, a short init container (`trust-bundle`: the same image and the same restricted settings, no network use) writes the image's own authorities followed by this one into a file in an in-memory volume, and the controller container (only it) gets `SSL_CERT_FILE` pointing at that file, so public endpoints keep working and the private authority is trusted as well. A Secret without the key, or whose text holds no certificate, keeps the pod from starting. |
| `trust.extraCertificates.key` | string | `ca.crt` | The key in that Secret that holds the certificate. A plain file name: letters, digits, dot, dash or underscore; no slash and no `..`. |

The check pods have no network, the backup and restore jobs make no https calls, and the worker pods are built by the controller, so none of them gets this trust file. Tools that use their own certificate store (for example `git`) do not read `SSL_CERT_FILE`.

### Network Policy

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `networkPolicy.enabled` | boolean | `true` | Enable NetworkPolicy. When true, inbound is denied by default (allow only if listener is enabled and rules are set); outbound is unrestricted by default (can be restricted with `restrict` and `rules`). Enforcement depends on the cluster CNI. |
| `networkPolicy.ingress.from` | array | `[]` | Ingress sources allowed to reach `listener.port` (when `listener.enabled=true`). Each is a NetworkPolicyPeer (for example `[{namespaceSelector: {matchLabels: {team: ops}}}]`). Ignored if listener is disabled. |
| `networkPolicy.egress.restrict` | boolean | `false` | Enable egress restriction. When true, only DNS (if `allowDns`) and `rules` are allowed. When false (default), outbound is unrestricted. |
| `networkPolicy.egress.allowDns` | boolean | `true` | When `restrict=true`, allow DNS queries (ports 53 TCP and UDP) |
| `networkPolicy.egress.rules` | array | `[]` | When `restrict=true`, additional outbound rules (raw NetworkPolicyEgressRule items, for example for external services) |
| `networkPolicy.jobs.egress.rules` | array | `[]` | Backup and restore Job pods are denied all ingress and egress by default. Use this to allow a custom backup command that must reach an off-cluster target (raw NetworkPolicyEgressRule items) |

### Check Sandbox: Pod Profile (Optional)

Lets the controller container build the bubblewrap sandbox that required checks run in. Off by default. Needs the seccomp profile file on every node and a cluster with user-namespace pods (Kubernetes 1.33 or later, containerd 2.0 or later or CRI-O). See the [Install on Kubernetes](../../../docs/guides/install-kubernetes.md#cluster-checks).

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `security.checkSandbox.profile` | string | `""` | Path of a seccomp profile relative to the kubelet seccomp directory, for example `forgecommand/check-sandbox.json` (copy `deploy/security/seccomp/forgecommand-check-sandbox.json` to `/var/lib/kubelet/seccomp/forgecommand/check-sandbox.json` on every node). When set, the controller container uses it as a `Localhost` seccomp profile with `procMount: Unmasked`, and the pod runs in its own user namespace (`hostUsers: false`). Must end in `.json`. Empty keeps `RuntimeDefault` and renders none of this. |
| `security.checkSandbox.appArmorProfile` | string | `""` | Name of an AppArmor profile already loaded on the nodes (`deploy/security/apparmor/forgecommand-check-sandbox`). Used only when `profile` is set. Empty renders no AppArmor setting. |

### Check Sandbox: Job Fallback (Optional)

Runs each controller-owned required check as a short-lived Kubernetes Job when the in-process sandbox cannot start. Off by default. The default chart has no Role, no RoleBinding, and no service-account token; turning this on adds a dedicated ServiceAccount, a namespaced Role (`jobs` create/get/list/watch/delete, `pods` get/list, `pods/log` get) and RoleBinding, a deny-all NetworkPolicy for the check pods, and an API token projected into the controller container only. Requires `networkPolicy.enabled=true` and a network plugin that enforces NetworkPolicy. See the [Install on Kubernetes](../../../docs/guides/install-kubernetes.md#cluster-checks).

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `verification.jobFallback.enabled` | boolean | `false` | Turn the Job fallback on. |
| `verification.jobFallback.image` | string | `""` | Image for the check pods. Empty uses the controller image (with `image.digest`), which carries `bash` and the check runner. With the Job fallback on, either `image.digest` or a value here ending in `@sha256:` and 64 lowercase hex characters is required (the chart refuses to render otherwise); the controller also refuses a result whose pod ran a different digest. |
| `verification.jobFallback.maxSeconds` | integer | `900` | Longest one check may run (30 to 86400). A check's own limit may be shorter. |
| `verification.jobFallback.tmpSize` | string | `64Mi` | Size of the in-memory `/tmp` of a check pod. |
| `verification.jobFallback.resources` | object | requests `100m` CPU and `256Mi` memory; limits `2` CPU and `2Gi` memory | Requests and limits of a check pod. `limits` is required so a check cannot use unbounded CPU or memory. |

### Worker Listener (Optional, Stage 18a)

Lets enrolled machines that run agents, and Kubernetes pods, connect out to the controller over mutual TLS 1.3. Off by default. The listener asks every route (except enrollment and a pod's one-use redeem) for a client certificate, so it is exposed with a Service and never with an Ingress or any proxy that would end the TLS. The machine authority (its key, its certificate, and the listener's own certificate) lives in the state volume (`/var/lib/forgecommand`), so a restart keeps the authority and every certificate it issued; nothing about it is in an `emptyDir`.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `workerListener.enabled` | boolean | `false` | Render the worker listener variables (`FORGECOMMAND_WORKER_LISTEN` as the bind `HOST:PORT`, `FORGECOMMAND_WORKER_NAMES` as the names separated by spaces), the worker Service, the container port and the NetworkPolicy ingress rule. If true, `workerListener.names` becomes required. |
| `workerListener.port` | integer | `9443` | Port of the worker listener inside the pod (1024–65535). |
| `workerListener.names` | array | `[]` | **Required when enabled.** The host names or addresses workers connect to; the listener's certificate carries exactly these. |
| `workerListener.bindAllInterfaces` | boolean | `false` | `false` binds the pod's own address. `true` binds every interface in the pod and adds `FORGECOMMAND_WORKER_ALLOW_UNSPECIFIED_BIND=1` (the traffic is still TLS 1.3 with a client certificate). |
| `workerListener.allowFrom` | array | `[]` | NetworkPolicyPeer items allowed to reach the worker port. Empty allows any source (the port requires a client certificate). |
| `workerListener.service.type` | string | `ClusterIP` | `ClusterIP`, `NodePort` or `LoadBalancer`. |
| `workerListener.service.nodePort` | integer | unset | **Required when `service.type` is `NodePort`** (1–65535; Kubernetes' usual range is 30000-32767). The port on every node that machines connect to: it is set on the worker Service and `FORGECOMMAND_WORKER_ADDRESS` (the address the pod's setup tells enrolling machines) uses it instead of `workerListener.port`. Ignored for `ClusterIP` and `LoadBalancer`, where the address keeps the listener port. |

### Agents as Kubernetes Pods (Optional, Stage 18b)

For a controller that runs in the cluster whose pods run the agents. Off by default. It needs `workerListener.enabled=true` (the pods reach the controller through the worker listener). With it on, the controller runs as a dedicated ServiceAccount (`<release>-<chart>-pod-launcher`, or the check launcher when the Job fallback is also on) with the same short-lived token the Job fallback uses (projected into the controller container only), and the chart renders **one namespaced Role and RoleBinding** in the namespace the worker pods run in with exactly the permissions `forgecommand cluster rbac --print` lists: Jobs (create, delete, get, list, watch), pods (get, list, watch), `pods/log` get, events (list, watch), and network policies (get, list). There is **no ClusterRole, no Secret, no namespace, and no write access to roles or network policies.** If the Job fallback is on as well and the namespaces are the same, the pods' Role (a superset of the check Role) is the only Role: no duplicate or broader rules.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `kubernetesWorkers.enabled` | boolean | `false` | Render the ServiceAccount token mount, the Role and the RoleBinding. Requires `workerListener.enabled=true`. |
| `kubernetesWorkers.namespace` | string | `""` | The namespace the worker pods run in. Empty: this release's namespace. |

**The chart does not render the worker pods' NetworkPolicy.** The pods have no network except the controller's worker listener and the model servers a cluster's configuration names, and the cluster's operator applies that policy; the controller only reads it, and verifies it before every pod. After installing, add the cluster and print what to apply:

```bash
forgecommand cluster example > cluster.json          # edit it: the namespace, the image pinned by digest, the model servers, the controller's address
forgecommand cluster add --cluster-id example-cluster --config cluster.json --reason 'a new cluster'
forgecommand cluster policy --print --cluster-id example-cluster   # the operator applies this NetworkPolicy
forgecommand cluster rbac --print --cluster-id example-cluster --subject SERVICE-ACCOUNT --subject-namespace RELEASE-NAMESPACE   # the same Role this chart renders (it lists the same permissions)
forgecommand cluster check --cluster-id example-cluster
```

Set `"access": {"mode": "in-cluster"}` in the cluster's configuration: the controller then uses the token this chart projects. The network plugin must enforce NetworkPolicy; `forgecommand cluster check` proves it with a probe pod before the cluster can be approved. If `networkPolicy.egress.restrict` is true, allow the controller to reach the Kubernetes API server and the worker pods' namespace in `networkPolicy.egress.rules`.

Model servers in the cluster (change them with `forgecommand cluster endpoint list|add|remove`, which shows a plan and digest first): an endpoint in the cluster configuration may carry a `tls` entry, so the pods reach it over verified HTTPS. The top-level `insecure_network` key in the cluster configuration is the only control for plain HTTP; the chart has no value for it. An absent key means `true` (existing configurations keep working), and `"insecure_network": false` refuses any configuration with a plain endpoint. `forgecommand doctor` shows `inference.cluster_network` as DEGRADED for each cluster with a plain endpoint, naming those endpoints; to fix it, replace each plain endpoint with a pinned one using `forgecommand cluster endpoint remove` and `forgecommand cluster endpoint add --certificate FILE` (see the Kubernetes guide); `insecure_network` becomes `false` when none is plain.

### Probes

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `probes.startup.periodSeconds` | integer | `10` | Startup probe check interval (how often to check before the container is considered up) |
| `probes.startup.timeoutSeconds` | integer | `10` | Startup probe command timeout (the health command can be slow on a loaded node) |
| `probes.startup.failureThreshold` | integer | `30` | Startup probe failures before the container is marked not-ready (30 × 10s = 5 minutes) |
| `probes.liveness.periodSeconds` | integer | `30` | Liveness probe check interval (restart the pod if it fails) |
| `probes.liveness.timeoutSeconds` | integer | `10` | Liveness probe command timeout |
| `probes.liveness.failureThreshold` | integer | `5` | Liveness probe consecutive failures before restart |
| `probes.readiness.periodSeconds` | integer | `15` | Readiness probe check interval (mark pod not-ready if it fails) |
| `probes.readiness.timeoutSeconds` | integer | `10` | Readiness probe command timeout |
| `probes.readiness.failureThreshold` | integer | `3` | Readiness probe consecutive failures before marking not-ready |

### Lifecycle

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `terminationGracePeriodSeconds` | integer | `60` | Grace period for the pod to shut down cleanly before SIGKILL. Must be at least 30. |

### Backup (Optional CronJob)

Automated backup runs on a schedule, writes verified backups to the state volume, and records results. A backup on the same volume is not disaster recovery; **copy it off-cluster as well.**

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `backup.enabled` | boolean | `false` | Enable the backup CronJob |
| `backup.schedule` | string | `"17 3 * * *"` | Backup schedule in cron format (default: 03:17 UTC every day). Must be a valid cron expression (9+ characters). |
| `backup.suspend` | boolean | `false` | Suspend the CronJob (still created, but no backups run) |
| `backup.successfulJobsHistoryLimit` | integer | `3` | Keep the 3 most recent successful backup jobs |
| `backup.failedJobsHistoryLimit` | integer | `3` | Keep the 3 most recent failed backup jobs |
| `backup.command` | array | `[]` | **Optional.** Custom container arguments (override default). Empty: use `[backup, create, --include-config]`. For an off-cluster target, also allow egress in `networkPolicy.jobs.egress.rules`. |

### Restore (Optional Job)

A backup never holds `state/machine-ca/` (the machine authority), `state/web-tls/` (the web authority, when the controller serves https itself), `state/credential-key`, `state/oidc/` (the identity provider's secret files), `state/keys/` (private certificate authority files), `state/backup-hmac.key` (the backup key), `documents/`, `skills/`, `requests/`, `folder-copies/`, the earlier `backups/`, the saved copies that `setup restore` reads, or `agent-program/` (the agent program the restored configuration points at, in the state root). It holds no `config/` unless made with `--include-config`; when the restore wrote no `controller.json`, carry the old `config/` as well, or the new pod is given the image's default configuration (no model servers, no repositories). Copy them from the old state volume into the restored one (private: folder 0700, key files 0600); without the machine authority every enrolled machine must be enrolled again, and the controller refuses to make a new one while its database records issued certificates. `restore plan` lists them. The step-by-step copy command is in the Kubernetes install guide.

One-time restore of a backup from another PersistentVolumeClaim into a fresh, empty claim. The restored controller starts emergency-stopped. Create the fresh claim first, run this Job, then install a new release pointing at the restored claim.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `restore.enabled` | boolean | `false` | Enable the restore Job |
| `restore.sourceClaim` | string | `""` | **Required when `restore.enabled=true`.** Name of the PVC holding the backup (read-only). The Job mounts it at `/backup`. |
| `restore.targetClaim` | string | `""` | **Required when `restore.enabled=true`.** Name of the fresh, empty PVC to restore into (must already exist). |
| `restore.backupPath` | string | `""` | **Required when `restore.enabled=true`.** Path to the backup directory inside the source claim (for example `.runtime/backups/forgecommand-backup-2026-10-07T03-17-00Z`). The Job mounts it as `/backup/{backupPath}`. |
| `restore.confirmDigest` | string | `""` | **Required when `restore.enabled=true`.** Digest printed by `forgecommand restore plan --from BACKUP_PATH --into TARGET_ROOT`. Format: 64 hexadecimal characters. |
| `restore.expectedSha256` | string | `""` | **Conditionally required.** The backup's manifest SHA-256 (`manifest_sha256`, proves every file) or the SHA-256 of its `controller.sqlite3` (`database_sha256`, proves the database only), recorded when the backup was made (`forgecommand backup create` prints both). Required **unless** `restore.acceptUnauthenticated=true`. Format: 64 hexadecimal characters. |
| `restore.acceptUnverifiedConfig` | boolean | `false` | With a database-only `restore.expectedSha256`: also restore the configuration and documents the restore plan lists as `unverified_files` (renders `--accept-unverified-config`). Without it, the Job refuses such a backup when it carries configuration or documents. `forgecommand setup kubernetes restore` shows those files and asks you before it sets this. |
| `restore.acceptUnauthenticated` | boolean | `false` | Restore without checking the backup's authentication code (HMAC). Use only if you verified the backup through other means. When true, a warning is printed. |
| `restore.command` | array | `[]` | **Optional.** Custom container arguments (override default). Empty: use `[restore, apply, --into TARGET, --from SOURCE, --confirm DIGEST, ...]` |

## Installation Walkthrough

### 1. Build or Load the Image

Build from source and pin the digest:

```bash
docker build --pull=false -t forgecommand:1.0.0 /path/to/repo
IMAGE_DIGEST=$(docker inspect --format='{{index .RepoDigests 0}}' forgecommand:1.0.0 | cut -d@ -f2)
echo "Image digest: $IMAGE_DIGEST"
```

Or load a pre-built image (for example from an offline bundle):

```bash
docker load < forgecommand-image.tar
docker tag <REPOSITORY>:<TAG> forgecommand:1.0.0
IMAGE_DIGEST=$(docker inspect --format='{{index .RepoDigests 0}}' forgecommand:1.0.0 | cut -d@ -f2)
```

### 2. Create Secrets (if Using Credentials)

The authenticated listener needs no Secret; issue its first token inside the pod after install.

Create a Secret for credentials (for example GitHub credentials):

```bash
kubectl -n forgecommand create secret generic forgecommand-github \
  --from-file=PATH_TO_CREDENTIALS_PROFILE
```

### 3. Install the Chart

```bash
helm install forgecommand ./deploy/helm/forgecommand \
  --namespace forgecommand \
  --set image.repository=forgecommand \
  --set image.tag=1.0.0 \
  --set image.digest=${IMAGE_DIGEST}
```

For the authenticated listener and credentials:

```bash
helm install forgecommand ./deploy/helm/forgecommand \
  --namespace forgecommand \
  --set image.repository=forgecommand \
  --set image.tag=1.0.0 \
  --set image.digest=${IMAGE_DIGEST} \
  --set listener.enabled=true \
  --set 'credentials[0].name=github' \
  --set 'credentials[0].existingSecret=forgecommand-github'
```

### 4. Verify Installation

```bash
kubectl -n forgecommand rollout status statefulset/forgecommand --timeout=5m
kubectl -n forgecommand exec forgecommand-0 -- forgecommand --root /var/lib/forgecommand health --probe --require-controller
```

### 5. Register a repository without stopping the controller

The controller serves a control socket inside the pod, so a repository registers live. Run `repo add` inside the running pod (a new pod or `kubectl run` cannot see the controller):

```bash
kubectl -n forgecommand exec forgecommand-0 -- forgecommand repo add /var/lib/forgecommand-projects/PROJECT --visibility private --plan
kubectl -n forgecommand exec forgecommand-0 -- forgecommand repo add /var/lib/forgecommand-projects/PROJECT --visibility private --confirm DIGEST
```

## Guides

- **[Install on Kubernetes](../../../docs/guides/install-kubernetes.md)** — Full walkthrough of setup, access, upgrades, backup/restore, and troubleshooting
- **[Deployment Options](../../../docs/deployment-options.md)** — Comparison of host, container, Kubernetes, and offline deployments
- **[Administer from the command line](../../../docs/guides/administer-from-the-cli.md)** — Upgrade, backup, restore, diagnostics, and cleanup commands

## Helm Lint and Validation

Lint and validate the chart:

```bash
helm lint ./deploy/helm/forgecommand
helm template forgecommand ./deploy/helm/forgecommand --debug
```

The chart rejects unsafe values:

- `replicaCount` must be exactly 1
- `persistence.accessModes` must be exactly `["ReadWriteOnce"]`
- `restore.enabled=true` requires `sourceClaim`, `targetClaim`, `backupPath`, `confirmDigest`, and either `expectedSha256` or `acceptUnauthenticated=true`

## Uninstalling

Uninstall the chart without losing the state volume:

```bash
helm uninstall forgecommand --namespace forgecommand --keep-history
kubectl -n forgecommand delete pvc state-forgecommand-0
# The PVC persists; a new release can attach it with the same name
```

To delete the state volume (destructive):

```bash
kubectl -n forgecommand delete pvc state-forgecommand-0
```

## Troubleshooting

See [Install on Kubernetes: If something goes wrong](../../../docs/guides/install-kubernetes.md#problems).
