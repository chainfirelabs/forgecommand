# Add a role, add a server or change a model on a model server

Use this page to give an existing model server another role, to add another model server after setup, or to record a change to the model a server serves. Each change goes through the controller: it plans the change, writes the configuration, imports a new Fleet version, qualifies it and asks before activating it. The examples use a server named `local-server-1` in a Fleet named `example-fleet`.

## Add a role to a model server

A role is a kind of task, and a model server is given only tasks of the roles it has. You need this section when a task waits because no model server has its role. The task stays `READY`, and the other ready tasks start without it ([When no model server can take a task](administer-from-the-cli.md#when-no-model-server-can-take-a-task) covers the other reasons). The commands below add a role to a server that your active Fleet already includes.

### Look at what the servers have

```bash not-tested=needs-model-endpoint
forgecommand setup endpoint list
```

For each model server it shows the model roles and the capability tier (`capability_tier`).

### Plan the role change

```bash not-tested=needs-model-endpoint
forgecommand setup endpoint add-roles local-server-1 --role test --plan
```

`--role` names only the roles to add, and the server keeps the roles it has. Repeat `--role` to add several at once. The plan changes nothing. It checks that:

- the server exists and is not retired;
- the active Fleet includes it and does not already give it the role;
- its capability tier is high enough for the new role;
- every server in the Fleet has a recorded telemetry source;
- no unfinished Fleet requalification names the server;
- the new Fleet version can be drafted from the configuration.

It then shows the steps it will take, the next free Fleet id for the new version (such as `example-fleet-001`), the deployment profile the version keeps, and a digest.

### Confirm the role change

Read the plan, then run the command it prints, which ends in the digest:

```bash not-tested=needs-model-endpoint
forgecommand setup endpoint add-roles local-server-1 --role test --confirm "<digest>"
```

You can also add roles from the Admin page (see [Admin page](admin-page.md)). You need an administrator account and a live admin session. Under "Fleet and qualification", find the "Add roles to a model server" card and select "Add roles". Choose the model server, tick the roles to add, add a reason if you want one, and select "Review". The preview shows the server, the roles added, the roles it keeps, the id of the new Fleet version, and why the whole version is qualified. "Add the roles and qualify" writes the roles into the configuration, imports the new version and starts its qualification. New work is paused while the servers are checked. When the results are ready, the page asks before activating the version, as it does for any requalification. If anything changed after the preview, the confirm is refused; select "Review" again.

If the qualification does not start after the import, the page says so. The new version stays imported and not active, and the active Fleet keeps serving. Fix the cause the message names. The card lists the version as imported and not active, with a "Qualify version" button that starts its qualification. While that version waits, adding the same roles again is refused, so a second copy is never imported. If you ask for other roles, or the configuration changed since, you get a new version instead.

The confirmation is refused if anything the plan checked has changed since. Otherwise it does this:

1. It adds the role to the server's entry in `config/controller.json`, if it is not listed there yet, and keeps a backup of the file in `endpoint-roles/`. The output names the backup.
2. It drafts and imports a new version of the active Fleet under the id the plan showed. The new version keeps the active version's health limits and case time limits.
3. It qualifies the new version, using the recorded telemetry source.

Qualification covers every role of every server in the new version, including the roles that already passed on the active version. A qualification belongs to the exact Fleet version it was earned for, and a version with more roles is a different Fleet, so no earlier pass carries over. Allow as long as a full qualification of that Fleet takes.

If you run the command at a terminal and the Fleet has one server, the qualification starts at once. When every role passes, it asks `Activate Fleet <id> now? [y/N]`, and it may ask a second question, for example when the server is reached over plain HTTP on a private network. The old version stays active until you answer yes. Activating does not pause or resume the controller.

If the Fleet has several servers, or you run the command without a terminal (a script or a pipe), it imports the new version and prints the `qualification run` commands instead. Run them yourself at a terminal, one after another. The run that completes the Fleet asks before activating.

### Raise the tier for repair tasks

The `bounded_repair` role, which repair tasks need, takes capability tier `advanced`. The other worker roles need only `basic`. The add-roles plan refuses a role whose work needs a higher tier than the server has, and prints the command that raises it. Raise the tier only if the server can do that work, because a higher tier also lets it be given other work of that level. The first command shows the change and a digest and writes nothing:

```bash not-tested=needs-model-endpoint
forgecommand setup setting capability_tier --endpoint local-server-1 --set advanced --plan
```

Run it again with `--confirm` and the digest it printed:

```bash not-tested=needs-model-endpoint
forgecommand setup setting capability_tier --endpoint local-server-1 --set advanced --confirm "<digest>"
```

Then plan the role:

```bash not-tested=needs-model-endpoint
forgecommand setup endpoint add-roles local-server-1 --role bounded_repair --plan
```

### Change the max risk or the slots

A server added by setup starts at max risk `LOW` with 1 slot, unless you chose other values when you added it. Requests default to `MEDIUM`, so a server left at `LOW` holds them. `forgecommand setup setting max_risk --endpoint local-server-1 --set MEDIUM` and `forgecommand setup setting slots --endpoint local-server-1 --set 2` each plan the change first, then make it when run again with `--confirm` and the digest. Both take effect for new work at once, with no restart. The Fleet record shows a new slot count after the server's next qualification, so nothing else needs to be done for requests to use it. See [administer from the command line](administer-from-the-cli.md) for the full commands, and the Model servers card on the Admin page for the same three limits.

### When a step fails

A refusal says what is wrong, why it matters and what to do next. These are the ones the plan or the confirmation can give:

| What it says | What to do |
|---|---|
| No role was given, or the role is not one the command knows | Give `--role` with a role from the list in `--help`. |
| The server is not configured, or is retired | Check the id with `forgecommand setup endpoint list` and use a server that is not retired. |
| No Fleet is active | Finish guided setup first (`forgecommand setup wizard`; see [Setup wizard](setup-wizard.md#the-model-server)). |
| The active Fleet does not include the server | Add the server to a Fleet with the setup wizard. |
| The active Fleet already gives the server these roles | Nothing to do. Name a role it does not have yet. |
| The capability tier is too low | Raise the tier as above, if the server can do the work, or leave that role out. |
| No telemetry source is recorded for a server of the Fleet | Record it with `forgecommand setup endpoint telemetry local-server-1 --local --plan`, run it again with `--confirm` and its digest, then plan add-roles again. For a server on another machine use `--machine` and `--service` instead of `--local`. |
| A Fleet requalification that has not finished names the server | Wait for it to finish, or stop it, then plan again. |
| The new Fleet version could not be drafted | Fix what the message names, then plan again. |
| The controller database could not be read, or the active Fleet has no matching stored version | Follow the next step the message gives; it may send you to `forgecommand doctor`. |
| The digest is not this command's digest | Something changed since the plan. Make a new plan and read it again. |
| The new Fleet version was not imported | The active Fleet is unchanged and no Fleet id was used. The message says what was already written. Fix the cause, then plan the same command again. |

If the qualification fails, the new version stays imported and is not active, the old version keeps serving, and the configuration already lists the new role. A run is also refused while the server has active work; wait for it to finish (`forgecommand workers list`). Fix the cause, then run the `qualification run` command that add-roles printed. It keeps the roles that already passed on the new version and runs the others (see [Fleet qualification](fleet-qualification.md#requalify-the-fleet) for what each failure means). If your fix changed something the Fleet version records, such as the model or its limits, plan add-roles again instead. It drafts another version under the next free id and says the configuration already lists the role.

If you answer no to the activation question, nothing is activated, and the run prints the commands that activate the version later. Run those when you are ready. Running `qualification run` again for the same version finds every role already passed, so it runs nothing and does not ask; add `--all-roles` if you want it to run everything again and ask.

If you decide not to go on, the active Fleet is unaffected: work keeps using its roles. The role stays in the configuration. `forgecommand setup endpoint roles` replaces a server's whole set of roles, but it refuses to take away a role that no other server holds unless the server is optional.

## Add a model server after setup

The wizard's Advanced step ([More model servers](setup-wizard.md#more-model-servers-advanced-optional)) adds a second or third server, and it does the same when you run `forgecommand setup wizard` again after setup is complete. Adding a server changes the Fleet, the set of models qualified together, so the wizard records a new Fleet version:

- A Fleet id is never reused. The wizard makes the new Fleet under the id that `fleet check-id` suggests. At a terminal you may type another free id, and an answers file may give it as `new_fleet_id`.
- Every server in the new Fleet is qualified again, the servers you already had as well as the new one.
- The active Fleet keeps serving until you activate the new one.

```bash not-tested=needs-model-endpoint
forgecommand fleet check-id "<fleet-id>"
```

Each server must be idle while it is qualified, so drain the workers first:

```bash not-tested=needs-model-endpoint
forgecommand workers drain
```

When the qualification is done and you have activated the new Fleet or decided against it, allow work again:

```bash not-tested=needs-model-endpoint
forgecommand workers resume
```

An extra server is reached over plain `http://` only, and only on this machine or at a private network address. The Fleet is written with one encryption setting for all its servers and its qualification connects over plain HTTP, so the wizard refuses an `https://` address for an extra server before it changes anything. Because the traffic is unencrypted, keep the server on a network you trust. To go on, you write a statement that you accept that risk. A server on another machine joins the same way, through the worker enrolled on that machine, which reports its restarts and memory use for qualification; two servers on one enrolled machine are refused. In an answers file, the yes for a new Fleet is the key `add_server_new_fleet`.

A connection to a cloud provider's model API or to an agent program is a different thing. It is added for jobs with `forgecommand jobs qualify` and `forgecommand jobs assign`, and each job is qualified on its own. That does not requalify the Fleet. See [A cloud model for planning and review](setup-wizard.md#a-cloud-model-for-planning-and-review-optional).

## Turn picture input on or off

A model server on this machine can be sent pictures once it has passed the Fleet's picture check. The model must really read pictures. ForgeCommand does not check this beyond the picture check.

First add the `vision` role, as in [Add a role to a model server](#add-a-role-to-a-model-server):

```bash not-tested=needs-model-endpoint
forgecommand setup endpoint add-roles local-server-1 --role vision --plan
```

Then plan the change. `--max-pictures` is optional, 1 to 4, and the current value is kept when it is left out:

```bash not-tested=needs-model-endpoint
forgecommand setup endpoint pictures local-server-1 --on --max-pictures 2 --plan
```

Read the plan, then run the command it prints, which ends in `--confirm` and a digest. `--reason` is recorded beside the backup. The change takes effect when the controller next reads its settings, once no worker is running.

To stop sending pictures, use `--off`. The server keeps its `vision` role. The plan is refused when the server is not on this machine, when it has no `vision` role (the message prints the add-roles command), when it is retired, when nothing would change, and when the active Fleet checked the server at another address. In that last case put the server back at that address, or qualify a new Fleet version at the new address, then plan again. The setting is not part of the Fleet record, so no new qualification is needed beyond the `vision` role passing. An administrator signed in on the Admin page can do the same with [Turn pictures on or off](admin-page.md#turn-pictures-on-or-off).

## Change a model

When a model server is updated (a new model, version, or configuration), ForgeCommand observes the change, records it, requalifies the endpoint, and activates the new Fleet version. The server itself is never touched. You change it, and ForgeCommand follows. To run this for a model server that is offline, see [Update dependencies offline](update-dependencies-offline.md#the-models).

### Hold the server first

To stop new work reaching a model server before you change its model, run `forgecommand fleet prepare-change ENDPOINT --plan`. It shows what would be held and the digest that binds it. Then run it again with `--confirm DIGEST`; there is no `--yes`. Running work is not stopped and no file is changed. The command is refused, with nothing changed, if the endpoint is not in the active Fleet or is already held for any reason. To undo it, run `forgecommand fleet release-hold ENDPOINT`, which lifts the hold only when the server matches the active Fleet.

`GET /api/v1/fleet` shows, for each endpoint of the active Fleet, `hold` (a reason code, its meaning, source and time, or null), `running` (how many claims run on it now) and `running_on_machines` (how many claims run on a machine's own model server for it; they are not counted in `running`).

While work runs on a local endpoint of the active Fleet, the controller also reads that endpoint's model server every `model_watch_seconds` (in `controller.json`; 300 by default; `0` turns the watch off; otherwise 60 to 3600). If the server is no longer the one the Fleet qualified, new work for that endpoint is held, and the hold shows on the attention list until you release it with `forgecommand fleet release-hold`. Running work is never stopped or changed. A server that cannot be read sets no hold: the attention list names the source that could not be read and how many endpoints share it, and the entry goes away once it reads again. An endpoint that a qualification run is using is skipped until the next time. Change the interval with `forgecommand setup setting model_watch_seconds --set SECONDS`, or `--clear` for the default. It applies at the controller's next dispatch cycle once no worker is running, with no restart.

These checks leave some changes unseen:

- An endpoint that declares no identity sources is checked against the catalog only. Nothing reads the server itself, so a changed model behind the same name is not noticed.
- A hosted API can change behind one name and digest without any sign the controller can see.
- A swap and a swap back between two checks is not seen.
- The end check proves the endpoint's identity when the work ended, not for each answer given during the work.

### Observe a change (read-only)

First, verify that ForgeCommand can see the new server identity:

```bash not-tested=needs-model-endpoint
forgecommand model observe --endpoint local-server-1
```

When the server has not changed, it prints `Nothing changed` and exits 0. When the server is different, it lists each difference: the model, catalog digest, program, configuration files, and build. Exit status 1 means the identity differs; exit 0 means it matches the recorded one.

The first time you observe an endpoint with hand-written digests in the configuration, the output shows `CHANGED` for the configuration digest and build. This is expected: it means ForgeCommand is reading the real identity from the running server.

When a catalog lists more than one model, use `--model ID` to name the one the server serves. For a file-based harness (not a container), pass `--build NAME` to name the version.

An endpoint that does not yet declare its identity sources (every endpoint configured before this release) shows "declares no identity sources". Name them on the command line; this is read-only and records nothing. Flags fill only parts the endpoint does not declare; to use a flag instead of a declared source, add `--replace-sources` (next section). For example:

```bash not-tested=needs-model-endpoint
forgecommand model observe --endpoint local-server-1 \
  --harness-container local-server-1 --engine docker \
  --config-file /home/example-user/.config/local-server-1/server.env
```

### Change a declared identity source

If the server is the same but its source moved (a renamed container, a moved file), name the new source and add `--replace-sources`. Check first (read-only; each line shows `old -> new`):

```bash not-tested=needs-model-endpoint
forgecommand model observe --endpoint local-server-1 \
  --harness-container local-server-1-new --engine docker --replace-sources
```

Then record it with `forgecommand model change` and the same flags plus `--replace-sources`. If the new source shows exactly the recorded identity, only the endpoint's declared sources are rewritten (backed up first; `--plan-only` shows the change and a digest and writes nothing) and the Fleet is untouched. If the identity differs, the ordinary change plan follows and shows each source change in it.

### Apply a change

When you are ready to record and activate the change, run the guided flow. `--service-unit` names the systemd unit that serves the endpoint (or use `--telemetry-machine` with `--machine-service` for a server on another enrolled machine); the requalification watches it for restarts, so one of them is required (not with `--plan-only`). The first change on an endpoint without declared sources also names them (they are then recorded with the change, so later changes need only `--endpoint`, `--service-unit`, `--actor` and `--reason`):

```bash not-tested=needs-model-endpoint
forgecommand model change \
  --endpoint local-server-1 \
  --service-unit local-server-1.service \
  --harness-container local-server-1 --engine docker \
  --config-file /home/example-user/.config/local-server-1/server.env \
  --actor "<your-name>" \
  --reason "Updated the model server"
```

The command observes the server, shows what has changed in words, and asks:

1. "Update the controller's endpoint configuration and import the next Fleet version? \[y/N]" Answer `y` to proceed or press Enter to decline. Nothing changes until you type `y`. If you decline, the plan is saved and you can resume later or apply it non-interactively.
2. "Activate Fleet NAME now? \[y/N]" The command requalifies the endpoint first; when every role passes, it asks this. Answer `y` to activate or press Enter to keep the old version active and let you review the commands.

If the requalification fails or you decline activation, ForgeCommand prints the exact `model change --resume PLAN_ID` and `model rollback` commands to run later. Until the new version is activated, dispatch to this endpoint is refused (fail closed): the old qualification no longer matches what runs.

### A file-based model server

For a server that is a program file rather than a container, name the file and its build:

```bash not-tested=needs-model-endpoint
forgecommand model change \
  --endpoint "<endpoint-id>" \
  --service-unit "<service-name>" \
  --harness-file "<path-to-file>" \
  --build "<version>" \
  --config-file "<path-to-file>" \
  --actor "<your-name>" \
  --reason "Updated the model server"
```

### Plan without a terminal (non-interactive)

To write a plan you can review and apply later:

```bash not-tested=needs-model-endpoint
forgecommand model change \
  --endpoint local-server-1 \
  --actor "<your-name>" \
  --reason "Updated the model server" \
  --plan-only
```

This writes the plan to a private directory, prints its digest and the exact `model apply` command, and exits 4. Nothing is changed. Later, apply the plan:

```bash not-tested=needs-model-endpoint
forgecommand model apply \
  --plan /path/to/plan/from/the/output \
  --confirm "<plan-digest>" \
  --actor "<your-name>" \
  --reason "Applying the reviewed plan"
```

Non-interactive apply never activates; after the configuration and Fleet are updated, it prints the commands to requalify and activate.

### Resume an interrupted change

If a change is interrupted (the process stops, the network fails, or you decline), resume it:

```bash not-tested=needs-model-endpoint
forgecommand model change --resume "<plan-id>" \
  --actor "<your-name>" \
  --reason "Resumed the model change"
```

`PLAN_ID` is the directory name printed when the change was interrupted. The command continues from the last completed step. A step is never repeated.

### Roll back a change

After you revert the model server to its previous state (by downgrading the container, file, or configuration), roll back ForgeCommand:

```bash not-tested=needs-model-endpoint
forgecommand model rollback \
  --endpoint local-server-1 \
  --actor "<your-name>" \
  --reason "Reverted the model server"
```

The command verifies that the server shows the previous identity before restoring the previous endpoint configuration and Fleet version, and refuses plainly (listing the differences) if it does not. When the previous qualification can no longer be used (expired, or made by an earlier ForgeCommand release), it offers to restore the configuration, requalify the previous Fleet version and then activate it, each after a y/N; add `--service-unit UNIT` if the change did not record one. Only the most recent change can be rolled back.

### If a model change fails

If the requalification fails or you decline the activation, ForgeCommand prints numbered steps for restoring the previous model server. It builds them from what it recorded for that endpoint: the configuration files to put back from your own backup, the container image or program file to return to, the model to serve again, the `model observe` command to check the result, and the rollback command. This command prints them again and changes nothing:

```bash not-tested=needs-model-endpoint
forgecommand model restore-guide --endpoint local-server-1
```

You make the changes yourself. ForgeCommand changes nothing on the model server, never restarts it or runs anything on it, and never stores what is in your configuration files, so keep your own copy of them. For each configuration file, ForgeCommand keeps only its path and digest. It keeps them in the change plan and with the endpoint's recorded identity. When it has those digests for the files both before and after the change, the steps name only the files that changed. That works for the first change of an endpoint too, if its recorded identity already holds the digests. `model change` records them, and so does `model change --replace-sources` when the server shows the recorded identity. An identity recorded by an earlier release has none until one of those commands records it again. ForgeCommand takes the earlier digests from the recorded identity, this change or an earlier change, and only when the set digest built from them equals the one that was recorded. Otherwise one digest covers the whole set of declared files, so the steps list the set and cannot say which file changed.

Rollback checks the server through the identity sources the endpoint declared before the change. It reads them from the change's verified backup of the configuration, so it can match even when the change replaced a source (`--replace-sources`). When the change replaced the configuration files, ForgeCommand cannot tell which files the server reads, and rollback checks only the files declared before the change. Before you roll back, make sure the server reads those files again and no longer depends on the new ones; the steps name both. If that backup is missing or damaged, rollback refuses and changes nothing. `model observe` compares the server with the new identity until you roll back, so it reports a match only after the rollback. Until then it also reads the new sources, so for a replaced source the check step adds `--replace-sources` and the previous source to the command.

For a change that is neither activated nor rolled back, the Fleet card on the Status and Admin pages shows the same steps under "Changing a model" to an administrator on a signed-in device that can hold a model for a change. Before the first account exists, a person's device that can do that sees them too.

### View change history

List all applied changes and rollbacks for an endpoint:

```bash not-tested=needs-model-endpoint
forgecommand model history --endpoint local-server-1
```

Without `--endpoint`, the list includes all endpoints. The output is read-only audit evidence of when each change was applied and rolled back.
