# Secure Usability Principles

Usability is an architectural requirement, not a documentation afterthought.

ForgeCommand must optimize simultaneously for:

```text
security
deterministic engineering control
ease of adoption and operation
```

## Secure path

The easiest supported path should also be secure.

Do not improve usability by:

- disabling authentication/authorization;
- exposing services unnecessarily;
- copying secrets indiscriminately;
- bypassing policy or verification;
- granting workers broad Git privileges;
- suppressing security warnings;
- choosing unsafe defaults.

Prefer:

- secure defaults;
- guided setup;
- sensible presets;
- capability discovery;
- preflight validation;
- actionable errors;
- progressive disclosure.

## Non-technical operators

Assume some users are not developers, DevOps engineers, Kubernetes administrators, Git experts, security engineers, or AI experts.

Technical terminology may be used where precision requires it, but user-facing documentation/UI should explain it on first use and keep terminology consistent.

Prefer:

> This machine cannot run the selected agent because the required runtime is not installed.

over opaque internal failure language.

Internal logs may remain technical.

## Progressive disclosure

Conceptually:

```text
simple default
→ guided configuration
→ advanced customization
→ expert-level control
```

Ordinary workflows should not require knowledge of lease semantics, runtime
session/pane IDs, quarantine refs, database schemas, or other internal
mechanics.
