# Review work with an adapter

This guide is for the administrator who decides what reviews changed work. You do not need an adapter to get reviews. While none is turned on, ForgeCommand uses the reviewer job list, or a person.

## Adapters

An adapter connects ForgeCommand to an assistant through a Python module that you allow by name. A file called a profile describes it: the model, the limits, the role it serves, and the capability and qualification it is tied to in an active Fleet (see [Fleet qualification](fleet-qualification.md)). A turned-on adapter with the reviewer role can review changes.

Three other things in ForgeCommand sound similar:

- A model connection says how ForgeCommand reaches a model, such as a model server you run, an agent tool or a hosted API. You manage connections on the Admin page, on the **Model connections** card.
- An agent tool is a command-line program that works with a model. It is one kind of model connection, and workers also run it to do tasks.
- A job list is the ordered list of model connections that one job uses. The reviewer job list is the one for reviews. An adapter is not an entry on any job list.

Reviews are the only work an adapter is chosen for today. A profile can name the planner role, but nothing routes planning to an adapter. You can also register and check an adapter for a worker runtime, but you cannot turn it on.

## Which one reviews

When a change goes to a model for review, ForgeCommand looks for an adapter first:

1. It looks at the adapters that are turned on, have the reviewer role and still pass their checks at that moment. If there are several, the one with the lowest ID reviews. IDs are compared character by character, so `reviewer-10` comes before `reviewer-9`, and a capital letter comes before a small one.
2. If there is no such adapter, ForgeCommand goes down the reviewer job list. If no entry on the list can be used, a person reviews.

To pass its checks, an adapter's Fleet binding and qualification must be current, and its profile and module must be the ones that were turned on. Its latest conformance result must also be the one that was in force when it was turned on. An adapter that fails any of this is passed over, although it stays turned on. The Adapters card on the Admin page marks it as not being selected. `forgecommand adapter status` and `adapter probe` still show it as `ENABLED`, and their plain output adds a line that says it is not being selected, why and what to do. After a conformance check on such an adapter, the plain output says what is left to do, for example to [restart it](#restart-a-turned-on-adapter).

Once ForgeCommand has chosen an adapter, it does not try another adapter or the job list if that one cannot be used. A person reviews instead. This happens when, for example:

- the project's operating policy does not allow the adapter's provider, model, runtime or machine;
- ForgeCommand cannot show that the reviewer is independent of the model that did the work;
- the adapter's tier is below the one the review requires;
- the adapter cannot be run, or its answer cannot be read.

There is one exception, for a review that has to stay local while the chosen adapter needs a cloud connection. The section [When a cloud adapter is given a review](#when-a-cloud-adapter-is-given-a-review) says what happens then.

If any adapter has ever been turned on and ForgeCommand cannot read its list of allowed modules, a person reviews.

### When a cloud adapter is given a review

An adapter that needs a cloud connection is given a review only when the work allows cloud use:

- Work from a Work request follows the cloud choice made on that request. Other work follows the repository's cloud access. [Cloud access](cloud-access.md) explains the setting. While cloud connections are off, the air-gapped lock is on or the cloud settings cannot be read, no work allows cloud use, and the Adapters card shows a warning that says so.
- A run asked to use local models only does not use the adapter, whatever the work allows.

Any other review goes to a reviewer on the reviewer job list that needs no cloud connection, or to a person. No other adapter takes it, even if another turned-on adapter is local.

A review can still go to a person when the work allows cloud use, for example when:

- the project's operating policy does not allow the selected adapter;
- the independence check refuses it;
- it cannot be run, or its answer cannot be read.

The required tier is checked before cloud use. If the adapter's tier is below the one the review requires, a person reviews, even when the work does not allow cloud use.

## Turn an adapter on or off on the Admin page

Open the Admin page, choose the Models tab and open the **Adapters** card. You need an administrator account, signed in on a device that has the full set of actions. A read-only sign-in, an automation and the emergency administrator cannot read or change adapters there.

The card names the adapter selected now for reviews that go to a model, and says under it when that adapter is not given a review. For an adapter that needs a cloud connection, it says that the work must allow cloud use. While cloud connections are off, the air-gapped lock is on or the cloud settings cannot be read, it warns that the adapter is given no review. The card does not list which repositories or Work requests allow cloud use. For each registered adapter the card also shows its state, its roles, its conformance result, and who last turned it on or off, when and why. Registering an adapter is done at the command line.

An adapter that is turned on but fails one of the [checks above](#which-one-reviews) is shown as turned on, not being selected, and the card's summary counts it. Open it to read which check failed first and what to do. Where a command on the controller's computer helps, the card shows it with the adapter's ID filled in. After a new conformance check has passed, choose **Restart**, so that the new result is recorded.

To turn an adapter on:

1. Choose **Turn on**.
2. Read the plan. It lists what will be recorded, says whether this adapter would be selected for reviews, and says when the selected adapter is not given a review.
3. Write why, in 1 to 500 characters. The reason is kept in the audit record.
4. Confirm that it is you. The page asks for your password, a code from your authenticator app, or both if your account has both. The proof works once, for this plan only.
5. Choose **Confirm with your password or code**. The button names only what your account has.

If the adapter's plan changed after you read it, nothing is turned on. Open it again and read the new plan. If your account has neither a password nor an authenticator, the page shows the command to run on the controller's computer instead.

To turn one off, choose **Turn off**, write why, and choose **Turn off** again. The sheet says which adapter would be selected for reviews once this one is off, or that none would be. No password or code is needed. A review that is already running keeps its reviewer. Later reviews are chosen as described [above](#which-one-reviews), so another turned-on adapter may take over.

### Restart a turned-on adapter

**Restart** turns an adapter off and on again in one step. Use it after a new conformance check has passed, because selection accepts only the result that was recorded when the adapter was turned on.

1. Choose **Restart** on the adapter that is turned on.
2. Read the plan, write why, and confirm with your password or code, as for turning it on.

If your account has neither a password nor an authenticator, the page shows the commands to run on the controller's computer instead. The section [At the command line](#at-the-command-line) explains them.

An adapter's record can name a benchmark run, as evidence only. A restart keeps the one on the record of the last time the adapter was turned on, and the plan on the sheet says which of these applies:

- `The restart records benchmark run <id>, carried over from the record of the last time this adapter was turned on.`
- `The record of the last time this adapter was turned on has no benchmark run id, so the restart records none.`

If turning it on would be refused, the sheet says why, nothing changes and the adapter stays on. In the rare case that turning it on is refused after the restart has already turned it off, the adapter stays off. The sheet says so and why, and the card then offers **Turn on**. Fix what the sheet names, then turn the adapter on. The history and the audit record show both steps of a restart.

To see which benchmark run an adapter's current turned-on record holds, read the card. A turned-on adapter shows one line, in one of these forms:

- `Benchmark run on its current turned-on record: <id>.`
- `No benchmark run is recorded on its current turned-on record.`

After **Turn on** or **Restart**, the success message ends with one of these sentences:

- `The new record holds benchmark run <id>.`
- `The new record holds no benchmark run.`

**Turn on** on this card records no benchmark run id, including after **Turn off** or after a restart that left the adapter off. To record one in those cases, turn the adapter on at the command line with `--benchmark-run-id`, as the next section describes.

## At the command line

Run these commands on the computer that runs the controller, as the account that owns the controller's state folder. This one lists the registered adapters, their state and the allowed modules. Add an adapter ID to see only that one. For each turned-on adapter that is not being selected, the plain output adds why and what to do, with a command where one helps. With `--json`, nothing is added.

```bash
forgecommand adapter status
```

Each adapter's block has a `Benchmark run ID:` line. It reads the id on the adapter's current turned-on record, or `none`, which is also what an adapter that is not turned on shows. With `--json`, each adapter row has `benchmark_run_id`, the id or `null`.

To turn an adapter on, print the plan, read it, then confirm it with its digest. The plain output ends with the whole digest, as `Plan digest in full`, and the command that confirms the plan, with your name and reason left for you to fill in. With `--json` after `forgecommand`, the digest is `payload_sha256`. The same applies to the plans of `restart`, `conformance` and `rebind`. The plan command exits with status 4 because it only plans. No password or code is asked for at the command line. If the Fleet, the qualification or the conformance result changed in between, the digest is refused.

```bash not-tested=needs-model-endpoint
forgecommand --json adapter enable "<adapter-id>" --plan
forgecommand adapter enable "<adapter-id>" --confirm "<digest>" --actor demo-admin --reason 'Reviewed and approved'
```

To restart an adapter that is turned on, use the same two steps with `restart`. It turns the adapter off and on again in one step and records the current conformance result. A restart plan has its own digest. The digest of an `enable` plan does not confirm a restart, and a restart digest does not turn an adapter on.

```bash not-tested=needs-model-endpoint
forgecommand --json adapter restart "<adapter-id>" --plan
forgecommand adapter restart "<adapter-id>" --confirm "<digest>" --actor demo-admin --reason 'Use the new conformance result'
```

A restart keeps the benchmark run id on the record of the last time the adapter was turned on, so you do not have to pass it again. To record a different run, add `--benchmark-run-id` to both steps. The run must already be recorded, and the id you give wins over the one on the record. The plain output of the plan says which applies, under `Plan digest in full`, in one of these sentences:

- `Benchmark run the restart will record: <id>, carried over from the record of the last time this adapter was turned on.`
- `Benchmark run the restart will record: <id>, as you gave it with --benchmark-run-id.`
- `The record of the last time this adapter was turned on has no benchmark run id and you gave none, so the restart records none.`

With `--json`, the output is the plan only. Its `payload` has `benchmark_run_id` and `benchmark_run_id_source`, which is `carried`, `given` or `none`. The digest covers both. If the id that would be carried changes before you confirm, or the confirm step names a different one from the plan step, the digest is refused because the plan has moved.

A refused restart exits with status 1. These messages say where it left the adapter:

- `The adapter was not changed and is still turned on.` Turning it on would be refused now, or the digest is not that of the current restart plan. Fix what the message names, print the plan again and confirm its digest.
- `The adapter was not changed.` with nothing about being turned on: it is not turned on or not registered, so there is nothing to restart.
- `Adapter '<adapter-id>' is now turned OFF.` The restart turned it off, and turning it on again was then refused. Fix what the message names, then turn it on with `adapter enable`, first with `--plan` and then with `--confirm`. `adapter enable` records no benchmark run id unless you add `--benchmark-run-id` to both steps. The restart plan you confirmed shows the id, so take it from there. `restart` works only on an adapter that is turned on.

Turning one off takes a reason and no digest. Turning it on again afterward records no benchmark run id unless you give one with `--benchmark-run-id`. An adapter that is off can also be removed. A removed adapter cannot be turned on again, and its history is kept.

```bash not-tested=needs-model-endpoint
forgecommand adapter disable "<adapter-id>" --actor demo-admin --reason 'No longer needed'
forgecommand adapter remove "<adapter-id>" --actor demo-admin --reason 'No longer needed'
```

## Get an adapter ready

A new installation has no adapter registered. The list of allowed modules that ships with ForgeCommand holds only catalog entries, which cannot be turned on this way. You need a module that implements the adapter, from you or from someone you trust, placed where the controller can import it.

First allow the module. With `--plan`, ForgeCommand finds the module file and computes its SHA-256 without running it. Read that file, then confirm with the digest the plan prints. Next, register the profile, and use `probe` to see whether it is ready. Probing changes nothing.

```bash not-tested=needs-model-endpoint
forgecommand adapter allow --id example-reviewer --module example_adapters.reviewer --attribute adapter --type assistant --kind example-review --plan
forgecommand adapter allow --id example-reviewer --module example_adapters.reviewer --attribute adapter --type assistant --kind example-review --actor demo-admin --reason 'Read the module' --confirm "<digest>"
forgecommand adapter register "<path-to-file>" --type assistant --actor demo-admin --reason 'First profile'
forgecommand adapter probe "<adapter-id>"
```

## The conformance check

An adapter cannot be turned on until its profile has passed the conformance check. The check calls your module with six fixed test inputs: a completed call, a call that changes nothing, a malformed answer, a missing answer, a cancellation and usage figures that are not reported. All six must give the expected result. The check uses no real model, so it says nothing about how good the reviews are.

While the check runs, the module is refused network connections and new processes. This keeps the test repeatable. It is not a security boundary, and it does not cover a thread that the module starts itself.

```bash not-tested=needs-model-endpoint
forgecommand --json adapter conformance "<adapter-id>" --conformance-id example-check-1 --plan
forgecommand adapter conformance "<adapter-id>" --conformance-id example-check-1 --confirm "<digest>" --actor demo-admin --reason 'First check'
```

The default mode, `registry`, runs your module. The other mode, `reference`, runs built-in stand-ins, and its result does not let an adapter be turned on.

Give each new check its own `--conformance-id`, for example `example-check-2`. An ID that has already run does not run again.

A new check in `registry` mode on an adapter that is already turned on stops it being chosen, even if the check passes. The new result is not in force until you restart the adapter: choose **Restart** on the Admin page, or use `adapter restart` [at the command line](#at-the-command-line). The plain output of the run ends with a warning that says so, and `adapter status` and `adapter probe` say that the adapter is not being selected until then. If the new check did not pass, a restart is refused and the adapter stays turned on and not selected. Once a later check passes, restart it.

## After the Fleet changes

An adapter stops passing its checks when the Fleet it is tied to gets a new manifest, when the qualification it relies on is replaced, or when that Fleet is deactivated or another Fleet is activated. `rebind` renews it: it registers a copy of the profile under a new ID, runs the conformance check, turns the copy on if the old adapter was on, and turns the old one off. A new ID can change which adapter has the lowest one. [Restart](#restart-a-turned-on-adapter) does not renew an adapter in this state, because turning it on again would be refused.

```bash not-tested=needs-model-endpoint
forgecommand --json adapter rebind "<adapter-id>" --plan
forgecommand adapter rebind "<adapter-id>" --confirm "<digest>" --actor demo-admin --reason 'New qualification'
```

## If something goes wrong

- An adapter is shown as turned on, with the line `It is turned on, but it is not being selected.` Reviews skip it and go to the next choice, so a person may review. The line names the failed check. Fix that, or run a new conformance check and [restart](#restart-a-turned-on-adapter) the adapter. After a check that did not pass, the output says `Warning: this check did not pass.` Run a new check once you have fixed the module or profile.
- Turning an adapter on is refused with `has no registry conformance run for its exact profile digest`, or with `not CONFORMANT, so it cannot be enabled`. Nothing was turned on. Run the [conformance check](#the-conformance-check) in `registry` mode, with a conformance ID you have not used before, then print the plan and confirm it again.
- A confirm step is refused with `The confirmation digest does not match the current enablement plan.` The same message exists for a rebind plan. The Fleet, the qualification or the adapter's state changed after you printed the plan, and nothing was changed. Print the plan again with `--plan`, read it, and confirm the digest it prints now.
- The Admin page says `The adapter's plan changed after you read it`. Nothing was turned on and your confirmation was not used. Open the adapter again, read the new plan, and confirm that.
- A restart ends with `Adapter '<adapter-id>' is now turned OFF.` The restart turned the adapter off, then refused to turn it on again. The message gives the reason. Fix that, run `adapter enable` with `--plan`, and confirm its digest. The adapter stays off until you do.
- A restart says `The adapter was not restarted and is still turned on` (on the page), or `The adapter was not changed and is still turned on.` (at the command line). Nothing changed. Fix what the message names and plan the restart again.
- A command says `is not registered. Register it first with 'forgecommand adapter register'.` Check the ID with `forgecommand adapter status`, which only reads. Register the profile if it is missing.
- A command says the adapter `was removed (tombstoned) and cannot be enabled again`. A removed adapter stays removed and its history is kept. Register a profile under a new ID.
- A restart says the adapter must be turned on to be restarted. It is off, or was never turned on. Use `adapter enable` instead.
- A rebind says the adapter is already bound to the current Fleet activation, or says `There is nothing to do.` The adapter does not need a rebind. Check it with `forgecommand adapter status`.
