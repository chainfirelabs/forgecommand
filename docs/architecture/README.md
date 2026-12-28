# Architecture

ForgeCommand is a local orchestration control plane. Its normal path is:

```text
plain-English goal
  -> agent command-line tool (cloud route) or qualified local planner
  -> validated task graph
  -> controller-selected OMP workers
  -> deterministic checks and independent review
  -> human approval for changed work
```

Open Multi-Agent Platform (OMP) is the worker runtime. Agent Client Protocol (ACP) is the structured protocol the controller uses to supervise OMP workers. SQLite is authoritative for tasks, attempts, dependencies, workers, leases, worktrees, branches, capacity, approvals, results, integration jobs, publication intents, events, audit records, metrics, model qualifications, and active Fleet state.

Herdr and OMP status are runtime evidence, not acceptance evidence. A worker result first enters a pending state. The controller then verifies immutable identities, Git lineage, allowed file scope, required checks, documentation impact, policy, review, and integration evidence. A worker reporting `SUCCESS` cannot skip these gates.

## Planning and dispatch

Each high-level goal becomes an immutable `TaskBrief` with a Secure Hash Algorithm 256-bit (SHA-256) digest. The controller creates or validates a bounded `PlanSpec`, persists the graph atomically, and selects the cheapest healthy capability that is freshly qualified for the required role, risk, tools, repository, context size, and available slots.

The configured agent command-line tool is the primary planner and reviewer where cloud connections are on and the repository is granted cloud access; otherwise planning and review run on the local route, or wait for a person. Local-only planning still requires qualified models and the same controller gates.

Every attempt has immutable task, attempt, dispatch, worker, model, worktree, base-commit, and lease identities. Capacity is claimed durably before process launch. A changed or unavailable model identity makes the old qualification ineligible.

## Execution and isolation

The controller-owned ACP runner starts OMP inside a bounded sandbox. File and terminal requests pass through controller policy and one-time approvals. Workers cannot write controller state, `.git` internals, unrelated paths, other worktrees, or remote providers. Terminal requests use a narrow direct-command policy and network restrictions.

The current Workstation deployment uses a conservative one-worker, one-inference-slot limit. The source development profile can express additional endpoints and slots, but installed capacity is defined by the active Fleet and fresh qualification evidence, never by a documentation claim.

## Verification and integration

Workers publish structured `ResultPacket` artifacts bound to the durable attempt. The controller preserves malformed, missing, duplicate, or mismatched results as failure evidence. Identity fields (schema version, task, attempt, dispatch, base SHA, worker, model) must match the controller-owned result template exactly. The descriptive fields the controller owns (`started_at`, `controller_version`, `policy_version`, `task_template_version`, `worker_configuration`) are replaced with the template values when a worker copies them wrongly or omits them; the raw submission and its hash are kept and one `RESULT_FIELDS_NORMALIZED` audit event lists each replacement.

Integration never occurs in a worker worktree. The controller creates an isolated integration worktree at the observed default-branch head, applies the verified candidate, and repeats required checks. In SHADOW mode, a verified no-change task may become accepted. Changed work stops for human approval and later manual publication; the real default branch and remotes remain untouched.

Documentation checks are blocking when a change affects user-facing behavior. Documentation candidates must descend from the verified implementation, remain in declared documentation scope, decode correctly, and contain valid local links.

## Models and harnesses

The worker runtime and model server are separate boundaries. Local model servers such as llama.cpp expose an OpenAI-compatible local interface. The controller probes a versioned list of configured endpoints, validates the exact `/v1/models` response, and schedules by qualified capability rather than model family name.

Any subset of endpoints may be offline. Unavailable endpoints are excluded without invalidating healthy endpoints. A harness, model, configuration, or material hardware change requires new qualification before dispatch.

### Guided model changes

When a model server is updated, the operator changes it first; ForgeCommand then observes the change, records it, and guides the operator through requalification and activation. The `model observe` command is read-only and shows the recorded identity versus what the running server shows. The `model change` command follows the same paused, drained, human-confirmed flow as `qualification run` and `fleet activate`: it observes the server, plans a backup and configuration update, asks for confirmation before applying, requalifies the endpoint, and asks again before activating the new Fleet version. Every step is journaled; an interrupted change can be resumed. Rollback restores the previous configuration and Fleet version only after verifying that the server shows the previous identity and the previous qualification is still valid. ForgeCommand never touches the model server itself; only the endpoint configuration in `controller.json` and the active Fleet version change.

## Operator surfaces

The loopback `/api/v1` API and dashboard are read-only projections through a shared bounded query service. They cannot transition controller state. Evidence is exposed as concise previews, digests, commit identifiers, and artifact references; raw logs, full packets, environment values, and credentials are not returned by default.

The controller binds to loopback. Remote viewing through WireGuard requires a separate authenticated reverse proxy or Secure Shell (SSH) tunnel; the controller itself is not exposed directly.

### Listeners and routes

The controller serves one route table, `src/forgecommand/routes.py`, on four listener shapes: `loopback`, `loopback-emergency`, `network`, and `socket`. Each row says the method and path, the shapes that serve it, the credential it needs before anything else is decided, its query options, and its handler.

A route is added by adding a row to that table. `service.py` dispatches from the table and has no routing chains of its own. A row with no handler stops the start.

`tests/fixtures/route_matrix.json` pins what every address answers on each shape. `tests/test_route_table.py` checks the table against it in both directions. `tests/test_page_data_routes.py` holds each page's reads (`PAGE_READS` and `NOT_ASKED_HERE`) to the table, so a page asks only for what its listener serves.

## Recovery

Reconciliation is result-first. On restart, the controller processes a durable result before considering runtime absence or lease expiry. Ambiguous live process identity retains protected capacity and stops for review. Partial worktrees and failure evidence are preserved.

See [architecture decisions](decisions.md), [security model](../security-model/README.md), and [recovery](../recovery/README.md).
