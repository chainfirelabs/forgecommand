# Architecture decisions

These decisions define the current product. Historical Beta contracts were removed from the tree; they are in git history at commit c9cb0eeb and are not current instructions.

## SQLite owns control-plane truth

Only controller services may change orchestration state. Runtime status, model output, dashboards, and provider responses are evidence. They cannot directly accept work or update lifecycle state.

## Task input is immutable

A `TaskBrief` is stored as canonical JavaScript Object Notation (JSON), identified by a SHA-256 digest, and referenced by every derived task packet. Legacy objective text is translated into the same contract. Remote references are recorded but never silently downloaded, and secrets are never copied into a brief.

## Plans are bounded and validated before dispatch

A versioned `PlanSpec` declares tasks, dependencies, roles, scopes, checks, and risk. Cycles, missing dependencies, overlapping parallel write scopes, digest mismatches, or an unqualified role fail before worker state is created.

## Capability selection is data-driven

Endpoint catalogs, health, qualification, role, risk ceiling, tool permissions, context capacity, repository access, load, slots, and recent reliability determine eligibility. Harness and model names do not create special workflow branches. The active Fleet is versioned and separately confirmed.

## Capacity ownership is durable

Required lease and capacity claims are acquired atomically before a worker process starts. Restart reconciliation releases only claims whose ownership is proven. Unknown process identity remains protected rather than guessed.

## Runtime adapters cannot accept work

Adapters discover capabilities, launch and observe workers, carry structured messages, cancel, and report usage when available. They never change controller lifecycle state directly. The current default is the controller-owned OMP ACP path; the older Herdr terminal interface remains compatibility evidence, not task truth.

## Permissions are one-time and identity-bound

ACP file and terminal requests are matched to an immutable attempt, session, tool-call identity, normalized request, and policy decision. Only one-time approval is selected. Replays are idempotent only for the exact same request; changed or ambiguous requests fail closed.

## Verification outranks model assertions

A process exit code, OMP terminal state, worker `SUCCESS`, or model statement cannot satisfy a deterministic gate. Results must bind to durable identities and pass scope, Git, check, lineage, review, and integration rules.

## Retry and deferral are deterministic

Retry policy consumes canonical failure classes, attempt history, risk, and durable policy versions. Decisions, reasons, counters, deferral times, and approval requirements are persisted. There is no unrecorded randomness or error-message substring matching. Ambiguous remote mutations are never retried before reconciliation.

## The dashboard reads; it never writes

The versioned loopback API and dashboard use controller query services and bounded reads. Those reads are read-only: they redact secrets and cannot write SQLite. A change made from the dashboard is never a database write. It is an authenticated controller intent that travels through the normal policy and approval gates, and the controller decides and records it.

## Missing telemetry remains unknown

Durations, tokens, and utilization are recorded only when observed, with source and collection time. Missing values remain `null`, never zero. Prompts, file contents, secrets, and arbitrary worker output are excluded from metric labels.

## SHADOW mode separates preparation from publication

The controller may prepare and verify local candidates. It cannot push, open or modify pull requests, merge into the real default branch, publish, deploy, change credentials, force-push, rewrite history, or bypass approval. Publication is manual in the current Workstation release. The one local act that writes files is a person's: with a current approval, the intents `folder.write` and `folder.restore` write an approved result into that person's own folder, and put that write back, in SHADOW mode only; a write and its restore are one act, and neither leaves the machine.
