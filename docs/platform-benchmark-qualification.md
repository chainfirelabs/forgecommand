# Platform benchmark and qualification contract

This is the generic Slice 10.2 contract for portable Platform model
benchmarking. It contains no workstation paths, private hostnames, host-specific
launchers, or model-server service names.

Slice 10.1 imports an explicit `EndpointManifest` and records a bounded model
catalog observation. Slice 10.2 adds a deterministic, non-activating benchmark
ledger. The current implementation accepts unauthenticated OpenAI-compatible
endpoints only; authenticated profiles and native provider login are future
adapter work.

Only unauthenticated OpenAI-compatible endpoint profiles are supported today.

## Five different states

The controller keeps these states distinct:

1. **Observed**: an explicit endpoint answered the bounded catalog probe.
2. **Benchmarked**: the fixed benchmark pack ran and produced bounded evidence
   for one exact model, endpoint, configuration, and resource identity.
3. **Recommended**: evidence was compared with role policy and suggested
   roles, context, or capacity. A recommendation is advice, not permission.
4. **Qualified**: an operator recorded fresh, exact-bound qualification
   evidence whose required gates passed.
5. **Active**: an operator explicitly confirmed a digest-bound Fleet activation
   containing the qualification snapshot. Only then may the capability become
   dispatchable.

Health or an observed `/v1/models` catalog never skips benchmarking,
qualification, or activation. Benchmark recommendations are always
`UNQUALIFIED`, `dispatch_eligible: false`, and `activation_authority: false`.
Recommendations never activate a Fleet, change a service, increase capacity, or
schedule work.

## Platform Quick v1

The implemented pack is `platform-quick-v1`, a deterministic protocol smoke
pack. It has 12 cases covering protocol structure, planning, routine
implementation, complex implementation, tests, documentation, seeded-defect
review, three context sizes, latency, and optional concurrency. It targets
completion within 15 minutes on a prepared machine, excluding downloads,
builds, and service installation.

These cases check bounded request/response behavior and exact protocol output;
they do not establish coding-role fitness, isolated review sessions, or
concurrency capacity. Every generated role recommendation is therefore
`UNKNOWN`, classified as `PROTOCOL_SMOKE_ONLY`, and reports capacity 1. A
future role-specific qualification suite may use this evidence as one input,
but a smoke pass is not a role qualification.

The implemented recommendation roles are:

- `planning`
- `routine_implementation`
- `complex_implementation`
- `tests`
- `documentation`
- `review`

The pack is fixed and digest-bound. Missing, failed, or malformed cases remain
evidence about the protocol only; they do not qualify or dispatch a role.

## Copyable workflow

First inspect the pack and validate a target envelope. The template in
[`examples/v1/benchmark-target-template.json`](../examples/v1/benchmark-target-template.json)
has valid structure and digest syntax, but its replacement values are
intentionally not bound to a real observation and cannot be imported as-is.

```sh
forgecommand benchmark packs
forgecommand benchmark target validate --input examples/v1/benchmark-target-template.json
```

Replace every template identity and digest with values from the same imported
manifest and the same `OBSERVED` catalog record. Then import the exact target:

```sh
forgecommand --root /path/to/controller-root benchmark target import \
  --input /path/to/benchmark-target.json \
  --actor operator \
  --reason "bind benchmark to observed model"
```

See [What only the command line does](guides/administer-from-the-cli.md#what-only-the-command-line-does).

The importer fails closed unless the manifest digest, endpoint target digest,
catalog observation digest, and model ID all match durable evidence. Importing
does not probe, benchmark, qualify, or activate anything.

Create a digest-bound plan, inspect its confirmation value, and run only after
explicit confirmation:

```sh
forgecommand --root /path/to/controller-root benchmark plan \
  --target-id target-id-from-import \
  --run-id benchmark-run-001 > benchmark-plan.json

forgecommand --root /path/to/controller-root benchmark run \
  --plan benchmark-plan.json \
  --confirm CONFIRMATION_FROM_PLAN \
  --actor operator \
  --reason "run platform quick benchmark"
```

The runner uses bounded POST requests to the exact imported endpoint. It does
not use ambient proxies, follow redirects, or retain unbounded responses. A
partial run is resumable; it remains interrupted until all pack cases have
durable outcomes.

Inspect status, evidence, and recommendations separately:

```sh
forgecommand --root /path/to/controller-root benchmark status --run-id benchmark-run-001
forgecommand --root /path/to/controller-root benchmark show --run-id benchmark-run-001
forgecommand --root /path/to/controller-root benchmark recommend --run-id benchmark-run-001
```

`status` reports the run intent and terminal state. `show` includes the
recommendations recorded for that run. `recommend` is a read-only view of the
role recommendations. None of these commands creates a qualification record,
changes Fleet state, or makes a worker schedulable.

## Conservative capacity

The default smoke result is one slot per exact target (`capacity: 1`). The
current pack cannot establish a larger capacity. Unknown memory, swap, restart,
OOM, or concurrency behavior blocks any larger recommendation.

Review independence is not established by declaring two IDs in a target. The
controller-owned isolated session evidence needed to prove separate execution
and review contexts is future work. Until that evidence exists, the smoke pack
does not qualify `review`, even when the same model is available twice. One
invocation must never review its own mutable context or approve its own result.

## Exact identity and invalidation

Every target and run is bound to the provider/model, endpoint and served
catalog, manifest and observation digests, harness/configuration/resource
identity, context/output limits, and runtime instance IDs. Changing any
material identity invalidates the evidence and requires a new target and run.

The current target contract records build, artifact, harness, config,
hardware, and resource provenance as `OBSERVED`, `ATTESTED`, or `UNKNOWN`.
Unknown provenance must have a null digest; a known provenance value must have
its 64-character digest. Do not invent pass evidence or hand-author a terminal
record.

## Qualification boundary and provider adapters

Benchmark output is advisory evidence only. A future qualification workflow
may apply policy gates and produce a `QualificationRecord`; a separate explicit
Fleet activation is still required before dispatch. Recommendations never
qualify, activate, or schedule.

The endpoint boundary currently permits unauthenticated OpenAI-compatible
profiles using explicit IP literals and ports, with configured private CIDR
allowlists where required. Credential references, native login, and
authenticated model-server profiles are not implemented in v1. Do not put
credentials in manifests, benchmark inputs, evidence, or logs.

Provider-neutral adapters may later qualify Codex, Claude Code, Gemini CLI,
local assistants, and other runtimes, but each must satisfy the same bounded
planning, execution, review, evidence, cancellation, and identity contracts.

## Qualified dispatch deployment impact

A policy profile can set `require_qualified_dispatch: true` to refuse dispatch
to unqualified capabilities fail-closed. When this flag is on, configured
capabilities must hold valid qualifications before the service resumes.

### Controller build binding

A qualification is stale when the running ForgeCommand release changes. A
qualification record is bound to the controller's build: the SHA-256 digest
of the installed package files (all `*.py`, `*.sql`, `*.json`, and `*.in`
files, sorted by package-relative path). Any code, migration, schema, or
contract change changes the build. After a release upgrade, existing
qualifications are stale and must be requalified.

**Read-only command:**

```bash
forgecommand qualification build-identity
```

Outputs a JSON document with `controller_build` (a 64-character hex SHA-256)
and `version` (the installed version). Use the `controller_build` value to
bind a new `QualificationRecord` when requalifying.

**Listing a Fleet version's qualification records (read-only):**

```bash
forgecommand qualification list [--fleet-id ID] [--manifest-digest DIGEST] --json
```

Prints `fleet_id`, the `manifest_digest` (the newest version of the Fleet unless
you name one), the `endpoints` that version names with their `roles`, and the
`records` bound to exactly that version. Each record shows `qualification_id`,
`manifest_digest`, `endpoint_id`, `result`, `observed_at`, `expires_at` and
`availability`, which the controller judges now (a record that is expired,
failed, revoked, superseded or bound to another manifest is `UNAVAILABLE`).
The setup wizard reads its qualification fact from this command.

### Quick vs. full requalification

A profile sets `min_qualification_kind` to `QUICK`, `STANDARD`, or `EXTENDED`
(default `QUICK`). The operator chooses the kind when requalifying:

- **QUICK**: the shorter qualification suite your Fleet manifest names for
  the role; restores dispatch after a release change unless the profile
  requires more.
- **STANDARD/EXTENDED**: fuller qualification runs; required when the policy
  demands them.

The kind is a property of the recorded qualification, not of a benchmark. A
`platform-quick-v1` protocol smoke pass is still not a role qualification.
The suite itself must be one the Fleet manifest's activation policy requires
for that capability and role.

Qualification kinds are compared with strictest-wins semantics: the highest
level specified by any policy layer applies.

### Requalification steps

One run of the built-in QUICK suite (`forgecommand-quick` version 2) produces
the evidence, the records and the activation plan; you only confirm and
activate. The configured endpoint must carry the full identity: its
`model_identity` must equal `provider/served_model_id`, or the capability is
refused with `RUNTIME_IDENTITY_MISMATCH`.

1. **Draft and import a Fleet manifest** (first time, or when the endpoint's
   identity or roles changed). `fleet draft` is read-only: it prints a
   canonical FleetManifest for the configured endpoints (loopback, no TLS,
   local-admin posture; every configured role requires `forgecommand-quick`
   version 2; health bounds `--max-latency-ms 120000`, `--max-restarts 0`,
   `--max-swap-delta-bytes 268435456`, out-of-memory kills never allowed).

   ```bash
   forgecommand --root ROOT fleet check-id <id>
   forgecommand --root ROOT fleet draft --fleet-id <id> --deployment-profile-id <profile> \
     --endpoint <endpoint-id> > fleet.json
   forgecommand contract validate fleet --input fleet.json
   forgecommand --root ROOT fleet import --manifest fleet.json --actor <name> --reason "<why>"
   ```

   A Fleet id is taken only while that Fleet is active (D-016). Importing a
   different manifest under an id that is not active (never activated, failed
   qualification, deactivated, or replaced by another Fleet's activation)
   records a new immutable **version** of the Fleet; importing the identical
   manifest again changes nothing. Importing a different manifest under the
   active id is refused with `FLEET_ID_TAKEN` and names the next free id
   (`<base>-001`, `<base>-002`, ...); `fleet check-id <id>` answers the same
   question read-only. Without `--manifest-digest`, `fleet status`,
   `fleet plan-activate` and `qualification run` use the newest version of the
   id. A qualification record binds one exact manifest digest and never carries
   over to another version: after importing a corrected version, run the suite
   again, then plan, confirm and activate that version. Activations and
   qualification records keep resolving to the version they were bound to.
   `fleet list` shows each id once with its `versions` count, the newest
   `manifest_digest`, and, for the active Fleet, the activated
   `active_manifest_digest`.

2. **Run the suite.** It refuses, changing nothing, unless the endpoint has the
   full identity, the Fleet is imported and requires each role to qualify with
   this suite, the endpoint has no active worker claims in the root, and
   restart telemetry is available. Restart telemetry comes from the systemd
   unit that serves the model (`--service-unit`, a user unit unless
   `--system-service`); without it the run is refused because a qualification
   with unknown telemetry is never valid. The run takes no controller lock, so
   a paused service may keep running.

   ```bash
   forgecommand --root ROOT qualification run --endpoint <endpoint-id> --fleet-id <id> \
     --service-unit <unit> [--system-service] --actor <name> --reason "<why>" \
     [--kind QUICK] [--ttl-days 30] [--roles <role> ...] [--all-roles] [--progress-lines]
   ```

   By default a run skips the roles that already hold a passing, still valid qualification for
   this Fleet version (the same model server, build, configuration and ForgeCommand build; not
   expired, revoked, replaced or overtaken by a later failure; kind at least the run's; agent
   program copy intact) and runs only the others. The summary's `kept_roles` names each skipped
   role and the record it was kept from; activation combines the kept and new records. When every
   role is kept the run says so and runs nothing. `--all-roles` runs every role again; `--roles`
   runs exactly the roles it names.

   On a terminal the run prints one plain line per test case to the error stream as it starts and
   finishes. `--progress-lines` prints the same lines when the output is not a terminal (the setup
   wizard uses it when it runs several servers together and puts each server's name in front);
   `--json` or `FORGECOMMAND_OUTPUT=json` still turns them off, and the result on standard output
   is never changed. For example: `forgecommand qualification run --endpoint example --progress-lines 2>progress.txt`.

   When the wizard runs several servers together, a model server on an enrolled machine whose
   newest report carries the same boot id as the controller's own machine is queued after the
   local runs (and the wizard says so in one line), because the two would share swap, memory-kill
   and restart counters. A false match only costs speed. What is left: the boot id is the
   machine's own untrusted report, so a stale report from before a reboot is not matched, and on
   a system where the controller cannot read its own boot id nothing is detected; in those cases
   set `qualification_parallel` to 1.

   The suite checks the model catalog and one bounded completion, then runs
   one short sandboxed worker case per role the endpoint declares: it adds a
   line (`implementation`), adds a passing unittest (`test`), adds a sentence
   (`documentation`), renames a function and its call sites (`refactor`),
   fixes a seeded failing test (`bounded_repair`) and performs a no-change
   assessment (`verification`). Each case runs in a throwaway root under
   `<root>/.runtime/qualification/qualification-run_YYYY-MM-DD_HH-MM-SS/work` (SHADOW, reviewer disabled,
   and the policy without `require_qualified_dispatch`; that relaxation is
   written into the evidence and the live policy is never changed). A role
   passes only when the controller itself verified the throwaway repository's
   check, simulated integration and stopped at the human gate for the
   unqualified capability; worker success is never acceptance. A role with no
   suite case fails closed (`no suite case for role`). A telemetry value
   outside the manifest health policy writes a FAIL record instead of a PASS.

   The `test` and `bounded_repair` cases are judged by **behavior, not by the
   wording of the code** (F-056). For `test`, the controller parses
   `tests/test_calc_extra.py` (with `ast`, never importing it) to confirm it
   defines `test_add_negative`, runs only that test on a copy of the verified
   candidate in the controller's own check sandbox (read-only tree, no
   network, fixed environment) and requires it to pass, then runs it again on a
   second throwaway copy in which `calc.add` is deliberately broken
   (`return a - b`) and requires it to fail an assertion. A test that still
   passes with `add` broken, such as `assertTrue(True)`, is rejected with
   "the test still passes when add is broken, so it does not test add"; both
   `import calc; calc.add(...)` and `from calc import add; add(...)` are
   accepted. The copies are removed afterward and the candidate is never
   modified. A check that could not run (no sandbox, time limit) proves
   nothing and fails the role. `bounded_repair` runs a small controller
   command that asserts `calc.add` on inputs beyond the visible test, so any
   correct fix passes and a hard-coded answer does not. The other cases
   (appending a line, adding a sentence, renaming) are text edits by
   definition and keep their text checks.

   **Suite version.** Behavior checks changed what the suite accepts, so the
   suite is `forgecommand-quick` version **2**. A Fleet manifest names the exact
   suite version it requires, and a qualification record satisfies only a
   manifest that names the same version: existing version 1 records stay valid
   for manifests that require version 1, `fleet draft` now requires version 2,
   and `qualification run` refuses a manifest that does not require version 2
   (`ROLE_NOT_REQUIRED_BY_FLEET`). To move a Fleet to version 2, draft and
   import a new version of the manifest, run the suite and activate as above.

   The run writes `<root>/.runtime/qualification/qualification-run_YYYY-MM-DD_HH-MM-SS/evidence.json`
   (canonical JSON, mode 0600, with bounded supporting files beside it), one
   PASS record for the roles that passed, one FAIL record for the roles that
   failed, and `plan.json`: the activation plan whose snapshot is the active
   Fleet's snapshot without this capability's earlier records plus the new
   PASS record. The plan names one confirmation id per confirmation type the
   activation needs, and the run prints one `fleet confirm-activation` command
   per type plus the `fleet activate` command, with the real ids filled in
   (the summary lists them under `activation_plan.confirmations`). It exits
   non-zero when no role passed. It never confirms or activates anything.

3. **Confirm and activate** (the commands the run printed). The confirmation
   is bound to the plan's digest, and the plan's digest includes its
   confirmation ids, so re-planning after confirming invalidates the
   confirmation. The account that activates must be the account that
   confirmed; `--actor` is only a label and does not change either. A
   first activation of a loopback Fleet needs only `FLEET_ACTIVATION`; a change
   of deployment profile also needs `PROFILE_CHANGE`.

   ```bash
   forgecommand fleet confirm-activation --confirmation-id <cid> \
     --confirmation-type FLEET_ACTIVATION --plan <run-dir>/plan.json \
     --expires-at <future time> --actor <name> --reason "<why>"
   # only when printed: a deployment-profile change
   forgecommand fleet confirm-activation --confirmation-id <cid2> \
     --confirmation-type PROFILE_CHANGE --plan <run-dir>/plan.json \
     --expires-at <future time> --actor <name> --reason "<why>"
   forgecommand fleet activate --event-id <id> --plan <run-dir>/plan.json \
     --confirm <plan_digest> --actor <name> --reason "<why>"
   ```

   When planning by hand, `fleet plan-activate` prints a note naming every
   confirmation type the plan needs; pass one `--confirm-id` per type.

**Evidence at record time.** When a record's `evidence_location` is
`local:qualification/...`, `qualification record` (and `supersede`) re-hashes
the file under `<root>/.runtime/qualification/` and refuses a digest mismatch,
a missing file, or a location that leaves that directory. Any other `local:`
location remains an operator attestation that the controller does not resolve.

**Expiry.** A qualification expires 30 days after the run unless `--ttl-days`
says otherwise. The `qualification` operator-state item turns `DEGRADED` from
7 days before the earliest expiry among the records that qualify a required
capability, naming the expiry time and the command
`forgecommand qualification run --endpoint <endpoint-id> --fleet-id <id>
--service-unit UNIT --actor NAME --reason TEXT`; at expiry dispatch is refused
as before. `forgecommand status`, the read-only API status and dashboard
routes, and the dashboard's Operator state panel show the positive line while
it is healthy.

**Advanced: the hand path.** A QualificationRecord can still be written by
hand from your own suite's evidence: run `forgecommand qualification
build-identity`, write the record with that `controller_build` bound to the
manifest endpoint's identity, record it with `forgecommand qualification record
--record <file> --actor <name> --reason "<why>"`, then plan, confirm and
activate with `forgecommand fleet plan-activate --fleet-id <id>
--qualification-snapshot <file> --confirm-id <cid>`, `fleet confirm-activation`
and `fleet activate`. Compute `payload_sha256` over the canonical payload (sorted
keys, compact separators); `contract validate` reports a wrong digest as
`PAYLOAD_DIGEST_MISMATCH`.

Only after the new Fleet is activated do capabilities become dispatchable
again on the new build. Before the service resumes after a release upgrade,
the authorized deployment must record a QUICK qualification for each
configured capability and activate the Fleet; otherwise all dispatch is
refused with a plain reason until the qualifications are in place.

### Result-format slips during an attempt (F-048)

A qualification attempt allows one try, so a small formatting slip in the
worker's result must not end it. On the ACP transport the controller therefore
tolerates correctable slips in the ResultPacket:

- a `completed_at` the worker filled in is ignored and replaced with the
  controller's own time; the published packet's controller provenance notes
  that the worker-supplied value was ignored;
- a result that is not valid JSON, is not one JSON object, or fails schema
  validation is returned to the worker as a plain error naming the problem, and
  the worker may write the whole result again. At most two such corrections are
  allowed in one attempt, each is recorded in the attempt's runtime evidence
  (`result_corrections`) and in the published packet; the third invalid write
  fails the attempt as before.

Nothing else is relaxed. An oversized result, supplied publication provenance,
an identity that does not match the TaskPacket, a conflicting second
publication, and any path or approval problem still fail the attempt
immediately. A corrected result is accepted only on the same terms as any other.

### Unqualified capability behavior

When `require_qualified_dispatch` is true, dispatch to an unqualified
capability is refused fail-closed before anything is created or claimed. The
task stays READY; the refusal is recorded (`DISPATCH_DEFERRED`); and operator
state shows it as `NEEDS_OPERATOR_ACTION` with a reason and the next step.

Even when `require_qualified_dispatch` is false, output from an attempt
dispatched to an unqualified capability is never automatically reviewed, never
auto-accepted (not even a no-change result), and always stops for human
approval. The unqualified status is recorded on the attempt.
