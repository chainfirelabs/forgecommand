# Adapters and component replacement

An *adapter* connects ForgeCommand to an assistant (for planning or review)
or to a worker runtime. ForgeCommand's core does not name any provider,
model, or tool: those are data in adapter profiles, endpoint manifests, and
configuration. Replacing a component means installing and enabling a
different adapter, not changing controller code.

## The allowlist

`config/adapters.json` lists every adapter implementation the controller may
load. Each entry names the implementation, its Python module and attribute,
the profile type (`assistant` or `runtime`), the adapter kind and protocol,
and the operations it provides.

- Modules inside the shipped `forgecommand` package need no digest.
- Any other module must declare `module_sha256`. The file is hashed before
  any of its code runs, and a mismatch is refused.
- Nothing is discovered automatically. An implementation that is not listed
  cannot be loaded.
- An entry may carry `"local": true` (FC-32.3; false when left out; any other value
  is refused). It is the allowlist author's statement that the route runs only on
  hardware you control, with no cloud connection. The capability registry counts a
  kind as a *local image reader* only when it takes images **and** is marked local;
  `offline_capable` is not used for this, and nothing is inferred. When a local
  image reader exists, the controller does not ask whether to read a request's
  pictures in the cloud. The shipped list marks nothing local.

ForgeCommand has three kinds of assistant: agent command-line tools, hosted APIs (see [Store a key](guides/cloud-access.md#store-a-key)) and local models. An agent command-line tool is one optional integration among these three, not a requirement. None is required: setup completes with no assistant connected. Without a planner a request is not planned: its card says so, points to the Admin page (Connect an assistant), and offers Ask again once one is connected; without a reviewer, changed work goes to human review. To connect a hosted API, see *Connect an assistant* in the [Admin page guide](guides/admin-page.md#model-connections).

### Allow an adapter: `forgecommand adapter allow`

You do not edit `config/adapters.json` or compute a SHA-256 yourself. Put the
module where the controller can import it (its directory on `PYTHONPATH`), then
ask ForgeCommand to write the entry. It finds the module file the way the
loader does, reads and hashes it, and **never imports or runs it**.

```bash
# 1. Plan: shows the entry, the file it found, its SHA-256, and a digest. Writes nothing.
forgecommand adapter allow --id example-reviewer --module example_adapters.reviewer \
    --attribute ADAPTER --type assistant --kind example-review --plan

# 2. Read the file the plan names ("Nothing from this module was run; review the file at ..."),
#    then confirm with the digest the plan printed.
forgecommand adapter allow --id example-reviewer --module example_adapters.reviewer \
    --attribute ADAPTER --type assistant --kind example-review \
    --actor NAME --reason TEXT --confirm PLAN_DIGEST
```

- `--type` is `assistant`, `runtime` or `machine`; it fixes the protocol and the
  operations the entry must carry, so you do not write them. `--local` states
  that the route runs only on hardware you control (never inferred; leave it out
  for false).
- A module outside the shipped package is written with its SHA-256 as
  `module_sha256`. A shipped module (`forgecommand.*`) is written with
  `module_sha256` null; the loader verifies the shipped file itself.
- An id that is already listed is refused unless you add `--replace`; the plan
  then shows the old and the new value of every field that changes, notably
  `module_sha256`. Use `--replace` after you have reviewed a changed module file
  (this is also what a "pinned SHA-256 does not match" refusal asks for). An entry
  that would change nothing is refused.
- Confirming is refused (`ADAPTER_ALLOW_CHANGED`, nothing written) if
  `config/adapters.json` or the module file is not what the plan described.
  Before writing, the previous file is copied to
  `runtime/adapter-allow_YYYY-MM-DD_HH-MM-SS/adapters.json.before` beside a
  `record.json` (who, when, the plan digest). The new file is read back with the
  loader's own reader, and the previous file is put back if it does not match. A
  new allowlist file is readable by its owner only.
- No restart is needed: the controller reads `config/adapters.json` again each
  time it needs an adapter and checks the module file against the pin before it
  runs any of it. The next step is `adapter register` (below). A machine adapter
  needs no profile; check it with `forgecommand machine readiness`.

## Lifecycle

```bash
forgecommand adapter register --type assistant --actor NAME --reason TEXT profile.json
forgecommand adapter probe --type assistant ADAPTER_ID
forgecommand adapter conformance ADAPTER_ID --type assistant --conformance-id ID --plan
forgecommand adapter conformance ADAPTER_ID --type assistant --conformance-id ID --confirm PLAN_DIGEST --actor NAME --reason TEXT
forgecommand adapter enable ADAPTER_ID --plan
forgecommand adapter enable ADAPTER_ID --confirm PLAN_DIGEST --actor NAME --reason TEXT
forgecommand adapter restart ADAPTER_ID --plan
forgecommand adapter restart ADAPTER_ID --confirm PLAN_DIGEST --actor NAME --reason TEXT
forgecommand adapter rebind ADAPTER_ID --plan
forgecommand adapter rebind ADAPTER_ID --confirm PLAN_DIGEST --actor NAME --reason TEXT
forgecommand adapter disable ADAPTER_ID --actor NAME --reason TEXT
forgecommand adapter remove ADAPTER_ID --actor NAME --reason TEXT
forgecommand adapter status [ADAPTER_ID]
```

An administrator signed in on the Admin page (Models tab) can do the same for `enable` and `disable` from the "Adapters" card, and can [restart a turned-on adapter](#restart-a-turned-on-adapter) there: it lists the adapters with who turned each on or off, when and why. Turning one on shows the plan, the routing effect and the first 12 characters of the plan digest, then asks for a fresh confirmation with the account's password or code. An account with neither is shown the two workstation commands instead, `forgecommand adapter enable ADAPTER_ID --plan` and then the `--confirm` command (for a restart, the same two with `restart`). Without `--json`, each of the `enable`, `restart`, `conformance` and `rebind` plans ends with the whole digest and the command that confirms it. The emergency administrator cannot use the card.

In the answer of `GET /api/v1/adapters`, each entry of `adapters` has a `not_selected` field. It is `null` for an adapter that is not turned on, and for a turned-on adapter that passes every check selection makes (it may still stand by behind an adapter with a lower ID). For a turned-on adapter that selection passes over, it holds `words`, fixed text that says why and what to do, and `command`, a command to run on the controller's computer, or `null` when there is none:

```json
"not_selected": {
  "words": "It is turned on, but it is not being selected. Since it was bound, its Fleet was deactivated or changed, another Fleet was activated, or its qualification changed. At the workstation, run this command. It prints the plan for a renewed copy of the adapter, or says why one cannot be made.",
  "command": "forgecommand adapter rebind orbit-planner --plan"
}
```

The field comes from the checks `AdapterLifecycle.select` runs, through the same read that runs no adapter code, so it reports the first check that failed: the stored profile, the allowlisted implementation and its module, the Fleet and qualification binding, or the conformance result. A newer conformance result than the one recorded at `enable` counts even when it passed; [restart the adapter](#restart-a-turned-on-adapter) to record it. The text of the controller's own error is never in the answer. Without `--json`, `forgecommand adapter status` and `adapter probe` print the same line and reason after their result for each such adapter, with the way out at the command line: `forgecommand adapter restart ADAPTER_ID --plan` for a conformance result or a changed module, the `rebind` or `probe` command for a binding. A `conformance ... --confirm` run on such an adapter ends by saying what is left to do. The JSON results and exit codes do not carry or reflect it, and if it cannot be worked out nothing is added.

Each entry also has an `if_turned_off` field, which is `null` unless the adapter is turned on. It says what turning that adapter off would change for reviews. `changes_selection` is `true` when it is the adapter selected for reviews now. `selected_after` is the adapter that would be selected for reviews once it is off (`null` when none would be), found by the checks `AdapterLifecycle.select` runs with this adapter left out. `words` is fixed text for the person, ending with the `review_limit` words of that adapter when there is one. The Turn off sheet reads this again when it opens. For example, with cloud connections off and a second reviewer turned on:

```json
"if_turned_off": {
  "changes_selection": true,
  "selected_after": "rework-reviewer-v1",
  "words": "rework-reviewer-v1 would be selected for reviews instead: of the other turned-on adapters that can be selected, it has the lowest id. rework-reviewer-v1 needs a cloud connection and cloud connections are off, so it is given no review now. Reviews go to a reviewer on the reviewer job list that needs no cloud connection, or to a person, and no other adapter takes them."
}
```

Each entry also has a `benchmark_run_id` field for a turned-on adapter: the benchmark run id on its current `ENABLED` record, or `null` when that record holds none. The field is absent for an adapter that is not turned on. For an adapter whose record names the run `example-run-001`:

```json
{"adapter_id": "example-adapter", "benchmark_run_id": "example-run-001"}
```

`forgecommand --json adapter status` gives each adapter row the same `benchmark_run_id`, and `null` for an adapter that is not turned on. Without `--json`, each adapter's block has a `Benchmark run ID:` line that reads the id or `none`. The Adapters card shows it for a turned-on adapter only.

The same answer has `routing.serving`, the adapter selected for each role (`null` when there is none), and `routing.review_limit`, which says when the adapter selected for reviews is not given one. `review_limit` is `null` when no adapter is selected for reviews. Otherwise it holds `words`, fixed text for the person, and `blocked`, which is `true` when the adapter needs a cloud connection and cloud use is stopped for every piece of work (cloud connections off, the air-gapped lock on, or cloud settings that cannot be read). For example, with cloud connections off:

```json
"review_limit": {
  "words": "It needs a cloud connection and cloud connections are off, so it is given no review now. Reviews go to a reviewer on the reviewer job list that needs no cloud connection, or to a person, and no other adapter takes them.",
  "blocked": true
}
```

When the selected adapter needs a cloud connection and no such stop holds, `review_limit` also has `short_words`, a two-sentence form of `words` that the Adapters card shows with a link to the guide section `/docs#adapters/when-a-cloud-adapter-is-given-a-review`. The field is absent in every other case, and `words` keeps the full text.

`blocked` is `false` in every other case, which is not a promise that a given review reaches the adapter. A cloud adapter then depends on the work: the repository's cloud access, or the choice made on a Work request, and a local-only run never uses it. Any selected adapter can still leave a review to a person, for example under the operating policy, the required tier or the independence check. The controller does not answer per repository, because a Work request carries its own choice. In the answer of `GET /api/v1/adapters/{id}/enable-plan`, the reviewer row of `effect.roles` ends its `words` with the same text for the adapter that would be selected afterward.

1. **Register** validates a profile against its allowlisted implementation
   and records it. Profiles are immutable; a change means a new profile.
2. **Probe** reports readiness without changing anything.
3. **Conformance** runs the standard suite against the real registered
   implementation through a test transport that makes no network or process
   calls. Like enabling, it is a two-step plan and confirmation: pass exactly one
   of `--plan` (prints the plan and its digest) or `--confirm PLAN_DIGEST`
   (runs it, and also needs `--actor` and `--reason`). `--mode` is `registry`
   (the default) or `reference`.
4. **Enable** is a two-step plan and confirmation, and it is a human-only
   decision: it needs a human principal and is bound to the plan you reviewed
   (see [access control](guides/answer-a-decision.md)). It requires a passing
   conformance result for that exact profile, an active Fleet endpoint, and a
   qualification for the role. A benchmark run may be attached as evidence,
   but a benchmark never enables anything by itself.
5. **Disable** stops selection. **Remove** marks the adapter as removed;
   history is never deleted.

6. **Rebind** renews an assistant adapter after the Fleet is activated again
   (see below).

Enabling currently applies to assistant adapters. Runtime adapters can be
registered, probed, and conformance-tested.

### Restart a turned-on adapter

Selection accepts only the conformance result that was recorded when the adapter was turned on, so a newer check leaves a turned-on adapter unselected even when it passed. Restart records the current result: it turns the adapter off and on again as one action. On the Admin page, select Restart on the "Adapters" card. It asks for one reason and one confirmation with your password or code, as Turn on does. Both halves are written in one database transaction, so nothing else can act between them. The enablement history gets a `DISABLED` and an `ENABLED` event, and the audit record gets `ADAPTER_DISABLED` and `ADAPTER_ENABLED` rows that carry the same intent id and `part_of` set to `adapter.restart`.

A refusal because the adapter cannot be turned on leaves it in one of two states:

- Turning it on would be refused now (for example its Fleet binding is no longer current). Nothing changes, the adapter stays on and no confirmation is used.
- Turning it on is refused after the restart has turned it off, because a check, the database or the audit record refuses at that moment. The adapter stays off. The answer says that it is off and why, and the card offers Turn on.

A restart also keeps the benchmark run id (evidence only) on the current `ENABLED` record. A `--benchmark-run-id` on the command line, or `benchmark_run_id` in the API, wins over it and must name a recorded run. With no id on the record and none given, the restart records none. Turning an adapter off and then on carries nothing over, and neither does the `adapter enable` advised after a restart that left the adapter off: the new record has an id only if you give one.

An API client does the same in three requests. First read the plan:

```bash
curl -H "Authorization: Bearer $SESSION" https://controller.example.test/api/v1/adapters/example-reviewer-v1/restart-plan
```

It needs the same sign-in as `GET /api/v1/adapters/{id}/enable-plan`, takes the same optional `benchmark_run_id`, and writes nothing. The answer holds `plan` (its `payload.kind` is `AdapterRestartPlan`), `plan_digest`, `precondition_digest`, `effect.roles` (what the restart changes for selection) and `load_note`.

`plan.payload.benchmark_run_id` is the id the restart will record, or `null`. `plan.payload.benchmark_run_id_source` says where it came from: `carried` (from the current `ENABLED` record), `given` (the request named it) or `none` (there is no id to record). The plan digest covers both fields. With no query, an adapter whose record names the run `example-run-001` answers with these two fields among the others in `plan.payload`:

```json
"payload": {
  "kind": "AdapterRestartPlan",
  "benchmark_run_id": "example-run-001",
  "benchmark_run_id_source": "carried"
}
```

To record another run, name it when you read the plan:

```bash
curl -H "Authorization: Bearer $SESSION" 'https://controller.example.test/api/v1/adapters/example-reviewer-v1/restart-plan?benchmark_run_id=example-run-002'
```

That plan has `"benchmark_run_id": "example-run-002"` and `"benchmark_run_id_source": "given"`, and its own digest. The read answers `400` for a run that is not recorded. It answers `409` when the adapter is not turned on or when turning it on would be refused, `404` for an adapter that is not registered, and `403` to anyone who may not read adapters. A restart digest never confirms `adapter.enable`, and an enable digest never confirms a restart.

A signed-in session then confirms that it is the account, with the purpose that Turn on uses, bound to the restart plan's digest. The proof works once and lasts 2 minutes:

```bash
curl -H "Authorization: Bearer $SESSION" -H 'Content-Type: application/json' https://controller.example.test/api/v1/step-up \
  -d '{"purpose": "adapter.enable", "target": "PLAN_DIGEST", "password": "YOUR_PASSWORD"}'
```

Then send the intent to `POST /api/v1/intents`:

```json
{
  "schema_version": "1.0",
  "intent_type": "adapter.restart",
  "target": "example-reviewer-v1",
  "params": {"confirm": "PLAN_DIGEST", "reason": "Use the newer conformance result", "step_up": "PROOF"},
  "precondition_digest": "PRECONDITION_DIGEST",
  "idempotency_key": "restart-example-reviewer-1",
  "issued_at": "2026-01-01T12:00:00+00:00",
  "expires_at": "2026-01-01T12:05:00+00:00"
}
```

`params.benchmark_run_id` is optional (at most 128 characters). Leave it out to confirm a plan read without it. If you named a run when you read the plan, send the same one:

```json
"params": {"confirm": "PLAN_DIGEST", "benchmark_run_id": "example-run-002", "reason": "Use the newer conformance result", "step_up": "PROOF"}
```

If the id that would be carried has changed since the read, or the intent's `benchmark_run_id` differs from the read's, `confirm` no longer matches and the restart is refused because the plan has moved. Nothing changes and no confirmation is used.

`adapter.restart` is a human-only decision with the scope `adapter:lifecycle`. From a session it needs an administrator account and the proof. The workstation, and a device token granted the scope there, send no `step_up`. A success has `outcome` `SUCCEEDED`, and its `result` names `event_id` (the new `ENABLED` event), `disabled_event_id`, `plan_digest`, `reauthenticated_by`, `step_up_id` and `benchmark_run_id` (the id on the new record, or `null`; the result of `adapter.enable` carries it too). A refusal has `outcome` `FAILED` and an `error.message` that says whether the adapter is still on or is now off. For a session the message is fixed text and the error type is `ConfirmationUsed` once the proof has been spent. For the workstation or a token, an adapter left off is reported as `AdapterRestartRefused` with the controller's own reason. Sending the same request again with the same `idempotency_key` returns the first answer, refused or not.

### After a Fleet activation: rebind

A profile records which Fleet activation and qualification it is bound to, and
that binding is part of the profile's digest, which conformance is pinned to.
The binding names the activation that authorized the profile (the *bound*
activation), not necessarily the activation in force. A new activation (an attended
or an unattended requalification) that keeps the same Fleet manifest and the same
qualification record leaves the binding valid: the adapter stays selectable, and
`adapter probe` shows "bound to activation N; activation M carries it". A rebind
is needed again only when something real changed:

- the Fleet manifest changed (a different version of the Fleet);
- the evidence changed (the active activation no longer holds the qualification
  record the profile is bound to, for example after a re-qualification of that capability);
- the Fleet was deactivated after the binding was made, or another Fleet was
  activated in between (a deactivation can be a revocation, so it fails closed).

The requalify answer and `forgecommand qualification requalify-fleet` name an
adapter only when the coming activation would need that rebind. An adapter whose
qualification evidence is expired, failed or no longer matches is reported
separately ("not usable now; a rebind will not fix this") with a pointer to
`adapter probe`; a rebind cannot repair it, so run a new qualification. If an
adapter's state cannot be read the notice says so and advises a rebind
conservatively. Running `adapter rebind` on a binding that still carries is refused
("There is nothing to rebind"), and nothing is written.

`adapter rebind` does this without editing a file. It copies the profile, changes
only the binding (to the active activation and the qualification the activation
carries for the same capability), registers the copy under a new ID
(`ID-r2`, then `ID-r3`, and so on) and runs registry conformance on it. If the
stale adapter was enabled, it then enables the new one through the same
human-only enable step and disables the stale one; an adapter that was not
enabled stays that way (`not needed` in the plan), and you enable it yourself
with `adapter enable` when you want it.

```bash
forgecommand adapter rebind orbit-planner --plan
forgecommand adapter rebind orbit-planner --confirm PLAN_DIGEST --actor alex --reason "Fleet reactivated"
```

The plan shows the old and new IDs and digests, the old and new activation and
qualification, the conformance plan digest, and each step with whether it is
`pending`, `done` or `not needed`. Its digest is bound to current state: if the Fleet,
a qualification or the adapter changes before you confirm, the confirmation is
refused and you run `--plan` again. The command refuses, with the reason and
what to do, when the binding is already current, no Fleet is active, the active
activation has no qualification for the adapter's capability, the qualification
no longer matches the adapter's provider, model, build or harness, the adapter
was removed, or the new ID is taken by a different profile. It stops at the first
failing step and says which steps finished; run `--plan` again and confirm to
continue, because finished steps are skipped. Every enable gate still applies.
Nothing is deleted: the old profile stays registered and shows as `DISABLED`.

## Existing configuration

If no adapter is enabled, ForgeCommand routes exactly as before, using the
planner, reviewer, and inference endpoints already described in
`config/controller.json`.

## Pictures in requests (Stage 17c)

A request can carry pictures (PNG, JPEG, WebP, GIF) among its documents. A planner or reviewer route is given the picture itself only when its adapter object declares
`accepts_images = True`. The controller prepares a separate request for each route it actually tries: an image-capable route receives the picture, while a text-only fallback receives the same frozen document list with the picture named as unreadable. At most four pictures of at most 4 MB each
are attached, **as files** (the agent command-line tool's `--image` option, one file per picture in a private temporary folder, mode 0600, checked against the picture's digest); a picture is never copied into the
request text as encoded bytes, so the planner request stays inside its size bound. The built-in agent command-line tool adapters (the legacy direct adapter, the isolated process supervisor and the
reviewer adapter) declare it when the controller gives them a source for the pictures; a local text-model adapter does not by default, so for it a picture is listed by name with the words
*(image not readable by this model)*. A local model can be given pictures by an operator (FC-32.4, set with `forgecommand setup endpoint pictures` or the Fleet card of the Admin page): its endpoint sets `accepts_images` (default false) and `max_pictures` (1 to 4, default 1), lists the role `vision`, and the Fleet's picture check passes for it. Only then do the local planner and reviewer adapters send up to `max_pictures` pictures, each checked against its digest and the 4 MB limit, as base64 image data in a multi-part chat message (`image_url` parts) to the endpoint's own `/v1/chat/completions`; the data is never logged, traced or stored. Until the check passes the endpoint is routed text-only. The flag is refused on an endpoint that is not on this machine or a declared private network. A request counts as readable locally (so the cloud question is not asked) only when every picture of it that could be attached (a picture type, at most 4 MB) fits the largest `max_pictures` of the qualified local readers; a request with more pictures than that is asked about as before, so no picture is dropped without the person being told. The picture verdict is tied to the endpoint's runtime identity (provider, served model, build, catalog, configuration and harness digests, resource profile) and, for an endpoint with `accepts_images`, to its address: changing the model or the address makes the verdict stale and the endpoint is routed text-only until it is qualified again. The declaration is a plain attribute on the adapter implementation, not a field of the stored adapter profile, so no profile digest changes. A request entry marks an
attachable picture with `attached_as_picture` and its `digest` and `size_bytes`. A PDF's extracted text (see [Send a request](guides/ask-for-work.md#send-a-request)) is passed as ordinary text and is never attached as a file.
The recorded planner request digest is the digest of the exact route-specific request that produced the plan. Documents reach a cloud route only when the request's cloud access allows it (D-027); see [Cloud choice](guides/ask-for-work.md#cloud-choice).
