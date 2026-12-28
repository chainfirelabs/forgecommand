# Security Requirements

Security is a design boundary, not an optional profile.

## Dispatch

Dispatch policy must consider:

- repository sensitivity;
- machine trust zone;
- network zone;
- internet/egress requirements;
- credential availability;
- customer data;
- runtime/provider restrictions;
- machine capability.

Both machine policy and runtime/provider policy must permit execution.

Never log secrets.

## Secure usability

Simplified workflows must not bypass:

- authentication;
- authorization;
- policy;
- verification;
- secret protections;
- publication controls.

## Publication boundary

Execution permission is not publication permission.

Workers do not automatically receive authority to:

```text
git push
create/merge PR
modify protected branches
publish releases
write GitHub/GitLab
```

Publication is controller-owned, policy-driven, and auditable.

Retain applicable:

```text
source commit
destination
authorization
effective policy
verification/review state
result
timestamp
```

## Secrets

Do not copy credentials automatically between machines.

Do not store SSH private keys in ForgeCommand unless a future explicitly designed secret subsystem requires it.

Backups should prefer references or established encrypted secret stores rather than plaintext secret dumps.

## Kubernetes

Kubernetes security follows the same rules plus least-privilege RBAC, conservative exposure, safe Secret references, and non-privileged container defaults.

See `kubernetes.md`.
