# Operator Interfaces and Troubleshooting

CLI, API, and dashboard must use the same controller authority model.

```text
CLI ───────┐
API ───────┼──> Controller intents/services ──> ForgeCommand
Dashboard ─┘
```

No interface may bypass controller policy or manipulate runtime adapters, Git,
or durable state directly.

## CLI

Prefer predictable commands, useful help, human-readable output by default, and JSON/structured output where appropriate.

Conceptual commands may include:

```text
forgecommand init
forgecommand status
forgecommand doctor
forgecommand machine ...
forgecommand agent ...
forgecommand task ...
forgecommand benchmark ...
forgecommand backup ...
forgecommand restore ...
forgecommand upgrade ...
```

Do not create commands merely because they are listed if an existing structure is better.

## API

The API should be schema-driven, documented, versioned where appropriate, consistent with controller concepts, explicit about errors, and safe to automate.

OpenAPI descriptions should explain important concepts rather than merely expose field names.

## Dashboard

Prioritize operator tasks:

- system health;
- connected machines;
- configured agents/runtimes;
- current and blocked work;
- capacity;
- review state;
- failures;
- backup status;
- available upgrades;
- required operator actions.

Use plain-language labels with technical detail available progressively.

## Controller intents

Examples include:

```text
create_task
cancel_task
retry_task
pause_project
resume_project
request_review
approve_escalation
change_profile
drain_machine
enable_machine
approve_publication
reject_publication
```

Intents must be authenticated, authorized, schema validated, idempotent, auditable, policy checked, and replay resistant where appropriate.

## Human-readable status

Operators should be able to answer:

```text
Is ForgeCommand healthy?
What is running?
What is blocked?
Why?
What failed?
Can ForgeCommand recover automatically?
What do I need to do?
```

Status should distinguish, where appropriate:

```text
healthy
degraded
blocked
waiting
failed
needs operator action
```

## Diagnostics

`forgecommand doctor` or equivalent should assess applicable:

```text
controller
database
configuration
filesystem permissions
runtime/assistant adapters
registered machines
runtime adapters
provider configuration
repository access
capacity
network reachability
migration status
backup state
Kubernetes deployment state when applicable
```

Diagnostics should classify OK/WARNING/ERROR/OPERATOR ACTION REQUIRED and provide concise remediation when known.

## Diagnostic bundle

A support bundle must redact secrets/private keys/tokens and avoid unnecessary source/customer data. Include only relevant versions, configuration summaries, health, and bounded logs.
