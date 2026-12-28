# Deployment Requirements

ForgeCommand is one product with multiple supported deployment surfaces.

Supported intentions include:

- single-host / home lab;
- Docker/Compose or equivalent container deployment;
- Kubernetes/cloud-native;
- distributed/multi-machine;
- offline/air-gapped.

Do not fork orchestration logic per environment.

## Single-host / home lab

Provide a low-friction path with:

- prerequisite checking;
- configuration bootstrap;
- state-directory initialization;
- secure default binding/authentication;
- health validation;
- first-run guidance.

## Containerized deployment

Externalize configuration, durable state, secrets, network exposure, and health checks cleanly.

Avoid hidden dependency on a developer workstation.

Deployment artifacts must be reproducible.

## Kubernetes

Kubernetes is a **first-class supported deployment target**, not merely future compatibility.

See `kubernetes.md`.

## Offline / air-gapped

Core controller operation must not inherently require internet access.

Document how to acquire/transport required:

- application artifacts;
- container images where used;
- dependencies/runtime components;
- checksums/manifests.

Do not make external telemetry, SaaS authentication, package downloads, or public registries mandatory for core operation.

## Distributed/multi-machine

Adding an execution machine should be a guided workflow rather than a manual integration project.

## This workstation

Portable product deployment remains separate from the operator's
machine-specific integration:

- the development checkout holds the product source;
- the publication checkout holds the hosting-facing copy;
- the deployment repository holds machine-specific configuration, version
  locks, validation, deployment, and rollback.

Any change affecting the local integration contract must be checked against
the deployment repository. After product completion, update the
machine-specific version/configuration/status/operations documentation and
deploy the approved release during an authorized maintenance window.

## Preflight validation

Detect common issues before or during deployment where practical:

```text
unsupported OS/runtime
missing/incompatible execution runtime or adapter
invalid configuration
inaccessible state directory
port conflict
missing credentials
incompatible database version
unreachable machine
unsupported runtime adapter
```

User-facing output should state what failed and how to correct it.

## Golden path

A new user should be able to follow documentation from:

```text
install
→ initialize
→ validate health
→ configure a runtime/agent
→ add/validate a machine
→ run work
→ understand the result
```

without modifying source code.
