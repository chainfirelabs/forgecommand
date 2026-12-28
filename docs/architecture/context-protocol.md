# Context and Handoff Protocol

Context efficiency is a development requirement and a ForgeCommand design principle.

## Default behavior

Do not ingest the repository or documentation broadly "just in case."

Inspect the smallest relevant set of files and load additional context only when the active task needs it.

During Phase 2 entry, build one bounded reuse map linking target areas to their
current owning paths, contracts, tests, and guarantees. Later stages should use
that map before repeating repository-wide discovery.

## Task packet

A delegated task should contain only:

```text
task_id
objective
scope
relevant paths/interfaces
constraints
acceptance criteria
required verification
minimal architecture context
dependencies
```

## Result packet

Workers should return:

```text
task_id
status
summary
files_changed
commits/artifacts
tests_run
verification_results
important_decisions
risks/failures
documentation_changed
```

Avoid raw terminal transcripts unless needed to diagnose a specific failure.

## Review packet

Opus or any independent reviewer should normally receive:

```text
objective
acceptance criteria
important architecture decisions
commit/diff
test evidence
verification evidence
known risks
specific approval question
```

Do not provide the worker's entire conversation by default.

## Durable handoff

At each entry/stage checkpoint update
`docs/state/CURRENT.md` with:

- completed work;
- architecture decisions;
- migrations;
- important interfaces;
- test/verification state;
- unresolved risks;
- next-stage dependencies;
- relevant commit.

New sessions should read the handoff rather than reconstructing state from chat history.

The detailed entry review belongs in the project's internal records.
Current product validation remains in the existing `docs/validation.md`; do not
duplicate its evolving history into every ForgeCommand handoff.

## Executable requirements

Prefer tests, linters, CI checks, migration validators, branding scans, Helm validation, and integration tests over repeatedly restating requirements in prompts.
