# Kubernetes: First-Class Deployment Specification

Kubernetes is a supported deployment surface for ForgeCommand. It is not:

```text
a Kubernetes dependency
a separate ForgeCommand edition
an automatic high-availability claim
a replacement for the controller-owned execution-adapter layer
a provider-specific architecture
```

The same ForgeCommand controller, policy, task, runtime-adapter, verification, and security semantics must apply on Linux, Docker/Compose, k3s, enterprise Kubernetes, and offline Kubernetes.

## Portability

Support, where applicable:

- upstream Kubernetes;
- k3s / lightweight home-lab Kubernetes;
- on-premises/private Kubernetes;
- managed Kubernetes;
- offline/air-gapped Kubernetes.

Do not make a specific cloud provider mandatory.

## Packaging

Provide at least one officially supported versioned installation path.

Prefer a maintained Helm chart unless the existing architecture clearly justifies another standard mechanism.

If Helm is used, support appropriate:

```text
helm install
helm upgrade
helm rollback (only where safe)
helm uninstall
helm template
helm lint
```

Configuration should be understandable through chart values rather than requiring hand-edited raw manifests. Rendered manifests must remain inspectable.

## Configurable deployment concerns

Expose relevant, understandable configuration for:

```text
image repository/tag/pull policy
private registry and imagePullSecrets
namespace
replica configuration
resource requests/limits
persistent storage / StorageClass / PVC size
configuration and Secret references
Service type
optional Ingress
Ingress class / hostname / TLS
NetworkPolicy
nodeSelector / affinity / anti-affinity / tolerations
logging / metrics
startup / readiness / liveness probes
```

Do not expose every implementation detail as a chart option.

## Namespace and RBAC

Default to namespace-scoped operation where practical.

Use least-privilege Kubernetes RBAC and dedicated ServiceAccounts where needed.

Do not default to cluster-admin, wildcard RBAC, or privileged ServiceAccounts.

Disable automatic ServiceAccount token mounting for components that do not require Kubernetes API access where practical.

## Pod/container security

Prefer, where compatible:

```text
run as non-root
no privilege escalation
drop unnecessary Linux capabilities
seccomp RuntimeDefault
read-only root filesystem where compatible
explicit writable volumes where required
```

Do not require privileged containers, hostPID, hostNetwork, or hostPath for normal deployment.

Any optional exception must be explicit, disabled by default, documented, and security reviewed.

## Secrets

Do not place plaintext secrets in committed Helm values.

Support Kubernetes Secret references.

Allow optional integration with external secret managers through established patterns without changing core ForgeCommand logic.

Offline/private operation must remain possible without external secret SaaS.

## Networking

Default exposure must be conservative.

Do not expose controller/API/dashboard publicly merely because ForgeCommand is installed in Kubernetes.

Support appropriate configurable:

```text
ClusterIP
Ingress
TLS
NetworkPolicy
```

Network policy should allow operators to constrain controller, UI/API, execution infrastructure, repositories/services, monitoring, and external-provider traffic.

## Health

Expose meaningful startup, readiness, and liveness probes.

Do not use deep dependency checks as liveness probes in ways that create restart loops.

Distinguish:

```text
process is alive
application can serve requests
dependencies are sufficiently healthy
```

## Resource configuration

Expose reasonable CPU/memory requests and configurable limits.

Do not assume GPU availability.

GPU resources belong to runtime/machine capabilities, not a controller requirement.

## Persistent state and SQLite

Kubernetes support does **not** require pretending the current SQLite controller is active-active.

If SQLite remains the durable controller store, default to:

```text
one active controller replica
+ PersistentVolumeClaim
+ safe single-writer migrations/upgrades
```

Prevent unsafe concurrent controller writers and competing migrations.

Kubernetes support and true high availability are separate capabilities.

A future active-active controller requires a durable state architecture explicitly designed for concurrent writers.

## Storage durability

ForgeCommand control-plane state must survive:

- pod restart;
- pod replacement;
- node rescheduling;
- image upgrade.

Use standard PersistentVolumeClaim behavior without hard-coding one storage provider.

## Logs/metrics

Logs should work naturally through stdout/stderr and retain structured logging.

Metrics/telemetry are optional and must not impose external SaaS dependency.

## Execution topology

Do not force a one-to-one mapping between Kubernetes nodes/pods and
ForgeCommand execution machines/endpoints.

The machine registry represents actual qualified execution endpoints.

A Kubernetes deployment may host controller/UI/supporting services and, where
appropriate, execution infrastructure without changing the adapter
abstraction.

## Kubernetes golden path

A documented operator with a functioning cluster should be able to:

```text
check prerequisites
→ configure namespace/values
→ provide secrets
→ provision/choose storage
→ install ForgeCommand
→ wait for readiness
→ access supported UI/API/CLI
→ configure runtime/agent
→ run first task
```

without modifying ForgeCommand source or hand-authoring manifests.

## Private registry / air gap

Support configurable image registries and `imagePullSecrets`.

Air-gapped Kubernetes must support mirrored local images and deployment artifacts.

Installation must not require public telemetry, license validation, package downloads, public registries, or SaaS authentication unless the operator explicitly configures a runtime/provider that requires them.

## Upgrades

Kubernetes upgrades follow normal ForgeCommand migration semantics:

```text
preflight
→ compatibility check
→ backup
→ obtain new chart/image
→ validate rendered config
→ controlled workload update
→ serialized migration
→ readiness validation
→ reconciliation
→ health confirmation
```

For SQLite:

- one active writer;
- no competing schema migrations;
- preserve the PVC;
- do not silently apply destructive schema changes;
- warn when rollback is unsafe due to migration incompatibility.

## Backup/restore

Application-level backup remains portable and is not replaced by vendor-specific VolumeSnapshots.

VolumeSnapshots may supplement backups where available.

Support automation through Job/CronJob or external automation without creating a separate backup format.

Restoring to a replacement cluster should support:

```text
install compatible ForgeCommand version
→ provision storage
→ provide required external secrets
→ restore backup
→ validate
→ reconcile repositories/machines
→ health check
```

## Diagnostics

Kubernetes-aware diagnostics should summarize applicable:

```text
ForgeCommand version
namespace
pod state/restarts
controller readiness
persistent volume status
configuration readiness
Secret references (never values)
Service/Ingress state
RBAC failures
NetworkPolicy symptoms
execution runtime/adapter reachability
database migration state
```

User-facing diagnostics still answer: what failed, why it matters, and what to do next.

## Required documentation

Provide:

- Kubernetes quick start;
- architecture overview;
- Helm/config reference;
- persistent-storage guidance;
- Secret-management guidance;
- Ingress/TLS guidance;
- NetworkPolicy guidance;
- resource sizing;
- home-lab/k3s example;
- managed-cluster example;
- private-registry example;
- offline/air-gapped example;
- upgrade;
- backup/restore;
- troubleshooting;
- uninstall;
- security considerations.

## Required tests

Where practical automate:

```text
helm lint
manifest rendering
clean install into ephemeral cluster (kind/k3d/equivalent)
controller readiness
API/dashboard readiness where applicable
persistent-state creation
pod restart/replacement with state preservation
config injection
Secret references
resource configuration
upgrade/migration
uninstall behavior
invalid config
missing Secret
unavailable storage
RBAC restriction
failed readiness
NetworkPolicy paths where supplied
```

If SQLite remains in use, explicitly verify one active writer, database persistence across pod recreation, no concurrent migrations, and safe upgrade behavior.
