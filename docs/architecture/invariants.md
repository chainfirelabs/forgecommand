# Architecture Invariants

These rules apply across every implementation stage and deployment surface.

## Authority

### ForgeCommand controller / durable state

ForgeCommand evolves an earlier controller; it is not a
second controller layered beside it. Preserve and migrate the current durable
services, contracts, ledgers, migrations, and tests.

Owns orchestration truth, including:

- projects and repositories;
- tasks, attempts, dependencies;
- dispatches and leases;
- machine assignments and capacity;
- results;
- review and verification state;
- integration state;
- publication state;
- policies/profiles;
- retention/recovery metadata;
- audit history.

### Runtime and execution adapters

The existing controller-owned runtime/assistant adapter layer owns execution
mechanics. At Phase 2 entry the current default is the OMP/ACP path, including
bounded process supervision, permissions, lifecycle signals, and interaction
with running agents. The older Herdr terminal interface is compatibility
evidence unless the current implementation review establishes a supported
active role.

Runtime, process, terminal, pane, session, or agent lifecycle state is not
acceptance evidence.

### Git

Owns source history and integration artifacts.

### Models/agents

Are replaceable compute. Their conversations are not durable project state.

## How task-state transitions are enforced

The rule "only the controller changes a task's state, and only along the allowed transitions" is enforced in code and by who holds a writable database. It is **not** enforced by a database trigger: nothing in the schema refuses an `UPDATE` of `tasks.state`.

- The allowed transitions live in `states.py` (`validate_transition`). Each controller module that writes a task's state calls it first; the statements that do the write
  are spread over several modules, and each relies on its caller having checked. A new write path must do the same, and review has to look for it.
- Only controller-side modules hold a writable `Database`. Workers and agents do not: a worker has a ledger of its
  own and reaches the controller only through the worker protocol, so it has no way to write a task row.
- A trigger was not added because the recovery paths legitimately move a task out of a state the normal path would not leave, and a trigger would fight them. The trade
  is that the invariant holds by the structure above and by review, not by the schema, so it can be broken by a new module that opens the database for writing.

Append-only ledgers are different: their rows are protected by triggers that refuse `UPDATE` and `DELETE` (see the migrations), and those do hold whatever code opens the file.

## One product core

Home-lab, Docker/Compose, Kubernetes, cloud-native, distributed, and air-gapped deployments use the same ForgeCommand core.

Environment differences belong in packaging, configuration, adapters, policies, storage, networking, and deployment artifacts, not in divergent orchestration logic.

## Controller discipline

- Durable decisions must survive controller restart.
- Dispatch/recovery operations must be idempotent where required.
- Conflicting repository integration is serialized.
- Cleanup is driven by durable state.
- Cleanup never destroys the only recoverable result.
- Remote execution and remote publication are separate privileges.
- Existing controller abstractions are extended or migrated before competing
  orchestration paths are considered.

## Security

Security takes precedence over convenience when they conflict.

The easiest supported path should still enforce authentication, authorization, policy, verification, least privilege, safe secret handling, and controlled publication.

See `../product/security.md`.
