---
name: forgecommand
description: Inspect and operate the local ForgeCommand orchestration control plane through its deterministic CLI. Use for task, repository, worker, blocker, integration, publication, recovery, metrics, pause, and emergency-stop operations managed by ForgeCommand.
---

# ForgeCommand

Use the installed `forgecommand` command as the control-plane interface. The controller owns task truth; Herdr panes only report runtime state.

Start with `status`, then use concise JSON from `repos`, `tasks`, `blockers`, `workers`, or `metrics`. Request deeper task or repository detail only when needed.

Never bypass the controller by sending routine work directly to OMP panes. Direct pane interaction is break-glass debugging and must be described as such.

Remote mutation, integration, publication, credential operations, controller deployment, and destructive GC require the controller's policy path. In `SHADOW` mode, do not attempt remote writes. Never treat a worker's `SUCCESS` or the controller's `done` as acceptance.

Prefer immutable IDs and SHAs. On ambiguous timeout or remote state, run reconciliation/status commands; do not blindly retry. Use `gc --dry-run` before any GC. `emergency-stop` preserves state and worktrees while stopping new dispatch, integration, and publication.

Common read commands:

```text
status
repos
repo show <repository-id>
tasks
task show <task-id>
blockers
workers
metrics
explain
recover
gc --dry-run
```

State-changing commands should be used only when authorized by the user and policy:

```text
repo pause <repository-id>
repo resume <repository-id>
task dispatch <task-id>
task cancel <task-id>
ingest-result <absolute-result-path>
verify-attempt <attempt-id>
verify-docs <documentation-job-id> <commit-sha>
integrate [task-id]
pause
resume
workers-drain
emergency-stop
```

`integrate` is a local integration simulation in `SHADOW`: it creates a controller-owned branch/worktree but cannot move the registered default branch or write to a remote. A changed candidate must stop at `HUMAN_APPROVAL_REQUIRED`; a verified no-change task may become `ACCEPTED`. Treat any different behavior as a safety failure.
