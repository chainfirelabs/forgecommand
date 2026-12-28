# Observability and operator state

ForgeCommand explains what it is doing through three read-only views: an
operator state for every task and health fact, a correlated event history,
and metrics derived from its permanent records. None of these commands
change the controller database, and none of them upgrade it; if the database
schema does not match the installed release, they say so and stop.

## Command output and the CLI log

Commands print plain English by default (D-017) and write the exact JSON result of every invocation to
`<controller root>/.runtime/logs/cli/cli-YYYYMMDD.jsonl` (private, redacted, rotated at 10 MiB, kept 14 days). `--json` or
`FORGECOMMAND_OUTPUT=json` prints the JSON instead. The `forgecommand status` operator lines
(`[DEGRADED] health:...`) are part of the plain output; in JSON mode they stay on stderr as before.

## Operator state

`forgecommand status` adds an operator summary. Every task and health fact is
in exactly one of these states, from most to least urgent:

| State | Meaning |
|---|---|
| `FAILED` | Something failed and will not recover by itself. |
| `NEEDS_OPERATOR_ACTION` | Nothing moves until a person acts (approval, publication, remote divergence, a failed worker runtime, an interrupted request, a ready task the controller keeps refusing to dispatch, or a state the controller does not recognize). |
| `BLOCKED` | Work cannot proceed right now, usually until a condition clears (a full capacity pool, an unreachable machine, an invalid capacity policy, a schema mismatch, an emergency stop, or policy that blocks the work). |
| `DEGRADED` | Working, but with reduced capability or progress (a task waiting for bounded rework, stale readiness, unavailable endpoints, an unknown capacity-policy state). |
| `WAITING` | Expected to proceed on its own (queued, deferred retry, reconciling a machine that lost contact). |
| `HEALTHY` | Nothing to do. |

A few conditions are worth knowing about:

- **Interrupted requests.** If the controller stops while carrying out a request
  (an intent), the request is recorded as interrupted and nothing is reported as
  done. For one day it appears as `NEEDS_OPERATOR_ACTION`, naming the request and
  target; check the target's state, then send the request again with a new
  idempotency key if it is still wanted. After that it stays only in the intent
  ledger.
- **Refusals stay visible.** A ready task whose last dispatch was refused
  because configured capacity is full is `BLOCKED` and says which pool, machine,
  or capability is full (`forgecommand capacity show`). A ready task that the
  controller cannot dispatch for another recorded reason, such as policy, is
  `NEEDS_OPERATOR_ACTION` with that reason. Nothing was claimed or started in
  either case.
- **Failed runtimes.** While any failed worker runtime run has not been
  acknowledged, the `failed_runtimes` health item is `NEEDS_OPERATOR_ACTION`
  and reports the true count. After reviewing them (their results were
  preserved), acknowledge them with `forgecommand acknowledge-failures --reason
  TEXT` (or `--runner-id ID` for one); each acknowledgment is audited and the
  runtime records themselves are unchanged.
- **Stalled work.** A `STALLED` task is `NEEDS_OPERATOR_ACTION`: it is not
  retried automatically, and its next step is `forgecommand task show TASK_ID`.
- **Truncated lists.** The summary always includes every task in an attention
  state and every task with an unknown state, plus the newest tasks. When more
  exist than are listed, `tasks_truncated` is true and `tasks_total` gives the
  real number.
- **Capacity policy.** If no capacity-policy activation has been recorded yet,
  the state is `unknown` and reported as `DEGRADED`, never as healthy.
- **Qualification.** The `qualification` health item shows whether dispatch is
  gated by qualification. It is `NEEDS_OPERATOR_ACTION` when the
  `require_qualified_dispatch` flag is on and a configured primary or
  environment capability lacks a valid qualification; `HEALTHY` when all
  configured capabilities have valid qualifications; `DEGRADED` with a message
  when the flag is off and something is unqualified, noting that unqualified
  output is always human-reviewed regardless of the flag setting. It is also
  `DEGRADED` from 7 days before the valid qualification of a required
  capability expires: the reason names the expiry time and the next step is
  `forgecommand qualification run --endpoint EP --fleet-id FLEET --service-unit
  UNIT --actor NAME --reason TEXT` (`FLEET` is a Fleet id; a qualification is
  bound to one exact manifest version of it and never carries over to a newer
  version, see `forgecommand fleet list` and `fleet check-id`). While the flag is on and everything is
  qualified and not near expiry, the item is `HEALTHY` and carries a positive
  line, for example `[HEALTHY] health:qualification: omp-acp:EP qualified
  (QUICK, roles implementation, test) until 2026-11-05T12:00:00+00:00`.
  `forgecommand status` prints that line on standard error, the read-only API
  `status` and `dashboard` routes return the item under `operator.qualification`
  (also when it is healthy), and the dashboard shows it in the Operator state
  panel.
- **Unknown is never healthy.** A fact the controller cannot determine, and a
  task state it does not recognize, are reported as `NEEDS_OPERATOR_ACTION`.

Each item has a plain reason and a concrete next command. Work waiting for
a machine to reconnect becomes `NEEDS_OPERATOR_ACTION` after 15 minutes, with
`forgecommand recover` as the next step. The human-readable lines go to
standard error, so standard output stays JSON.

## Events and traces

```bash
forgecommand events [--task TASK] [--machine MACHINE] [--dispatch DISPATCH] [--limit N] [--after ID]
forgecommand trace TASK_ID
```

Audit events now carry the identities needed to follow work across the
system: project, repository, task, attempt, dispatch, lease, machine,
runner, capability, review decision, integration job, publication intent,
and the effective policy digest. Audit events can never be changed or
deleted. Events recorded before this release keep empty correlation fields.

`trace` assembles everything known about one task: events, attempts, retry
decisions, review decisions, result transfers, integration, publication, and
the policies that applied. Sensitive values are redacted.

`trace` also shows, read-only and bounded:

- `selection_exclusions`: why capabilities (and so machines)
  that were not chosen at the newest selection were excluded, such as a stale
  machine or exhausted capacity. The controller records this once per change
  as a `DISPATCH_CAPABILITY_EXCLUDED` audit event, so it survives restarts.
- `execution`: for each attempt, the capability, machine, runtime adapter and
  model identity that were claimed, the runtime run, the provider binding
  (endpoint, model, Fleet), and changed files. Files a worker reported are
  listed apart from files controller verification recorded, because worker
  output is a claim, not proof. Lists stop at 100 names and say so.
- `failure_remediation`: plain-language next steps for each retry decision's
  failure class. To add advice for a specific provider or endpoint (for
  example, how to refresh its sign-in), create `config/provider-hints.json`:

  ```json
  {"schema_version": "1.0", "hints": [
    {"endpoint_id": "ENDPOINT_ID", "provider": "PROVIDER", "failure_classes": ["AUTHENTICATION_UNAVAILABLE"], "hint": "text"}]}
  ```

  Each hint names an `endpoint_id`, a `provider`, or both (both must match);
  `failure_classes` is optional. Hints are display text only and never change
  a retry decision. A missing file means general advice only; a damaged file
  is ignored and reported in `failure_remediation_notice`.

## Metrics

```bash
forgecommand metrics
```

Metrics are calculated on demand from permanent records: accepted changes
per hour, first-pass acceptance, failure rate by class, recovery time,
backlog age, human rework, documentation completion, machine and capacity
utilization, provider and model utilization, review yield by mode, and
remote dispatch and transfer success. A value that cannot be determined is
reported as unknown with the number of samples, never as zero.

`GET /api/v1/metrics` on the read-only API returns the same derived summary in
its `summary` field, computed from permanent records on the current snapshot.
(`samples` is still present for compatibility and is always empty.)

## Dashboard

The dashboard shows an **Operator state** panel ("What needs you first") with
the overall state, the most important item, why, and what to do next, ahead of
the list of work needing attention. When the controller asks for credentials,
the dashboard shows an access-token field (a password input) instead of a
browser prompt. The token is kept only for that browser tab (unless the person chose
**Remember this device** when signing in), sent in a header, and never in a cookie or an address (the one exception is the one-time sign-in link from the Admin page's QR code, whose token is moved out of the address at once), and the page says whether the token was refused, lacks the
`read` scope, the request was answered with an error, or the controller did not answer. A task state this dashboard does
not recognize is shown as its raw name rather than hidden.

`forgecommand doctor` also opens the database read-only. It still checks
local services and endpoints, but it never changes controller state.
