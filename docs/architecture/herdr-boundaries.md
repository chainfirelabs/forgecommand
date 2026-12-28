# Existing Herdr Boundaries and Multi-Machine Execution

ForgeCommand is the Phase 2 evolution of an earlier controller codebase.
Do not create a second controller or replace current execution adapters with a
competing SSH/terminal orchestration system.

At entry, current architecture records identify the controller-owned OMP/ACP
path as the default execution mechanism and the older Herdr terminal interface
as compatibility evidence. The Phase 2 reuse map must verify the current state
before Stage 8 design.

For source development, current CLI implementation, schemas, contracts, and
tests in the development checkout are authoritative. Installed
Workstation help may describe an older release and must not silently override
newer source behavior. Never invoke live commands merely to discover source
syntax when deterministic inspection is sufficient.

## Machine registry

Extend the current durable endpoint, capability, Fleet, lease, repository, and
environment abstractions into a coherent machine registry. Do not introduce a
parallel registry until the entry reuse map proves the current abstractions
cannot satisfy the requirement. Track enough information to schedule safely,
including:

```text
machine_id
display_name
herdr_profile
enabled
health
last_contact
OS/architecture
trust_zone
network_zone
egress_policy
available runtimes
available provider/model capabilities
repository capabilities
CPU/memory/GPU capacity where applicable
configured concurrency
current allocations
capability tags
```

Do not store SSH private keys in ForgeCommand.

An execution/runtime profile is transport metadata, not the durable
ForgeCommand machine identity.

## Capability discovery

Before dispatch, establish whether the target has the required:

- compatible execution runtime/adapter;
- agent/runtime/provider configuration;
- repository access;
- toolchain;
- compute capacity;
- network permission;
- required credentials;
- trust classification.

Missing capability makes the target ineligible. Do not blindly copy credentials/configuration between machines.

## Machine-scoped identities

Runtime workspace/session/pane/agent identifiers are not globally unique.

Use compound identity containing at least:

```text
machine_id
runtime_profile
workspace_id
pane_id
agent_id/name
task_id
attempt_id
dispatch_id
lease_id
```

Resolve the machine and qualified adapter before every control operation.

## Guided onboarding

Normal machine onboarding should report in plain language:

```text
reachable / unreachable
runtime/adapter available / missing
runtime capabilities
repository access
credential readiness
policy restrictions
available capacity
ready / not ready
```

## Failure semantics

ForgeCommand's existing controller services own retry/backoff, leases,
idempotency, reconnect handling, duplicate suppression, and restart
reconciliation.

Connectivity loss does not automatically mean worker failure. Reconnection does not automatically authorize redispatch. Reconcile first.
