# Multi-repository environment preview

This workflow is deliberately boring: inspect local facts, preview the proposed
environment, make only editable changes, confirm the exact preview, and show it
again.  It does not dispatch work.

## In the application

An administrator can do the whole workflow from the **Environments** page
(`/environments`, signed in); no file or path is typed.

1. Under **New environment**, tick the repositories (only those registered with
   the controller are listed, with whether each can be drafted now) and select
   **Draft the plan**.  The controller inspects the checkouts itself and drafts
   the preview; nothing is changed yet.
2. Under **Review and change the draft**, change the risk, the acceptance
   criteria (the controller's own criteria stay), or the scopes and checks the
   registry already grants, then select **Apply the changes**.  The plan gets a
   new digest.  **Discard the draft** throws it away.  The draft lives only in
   the open page, so reloading the page loses it.
3. Give a reason and select **Confirm**.  Confirming asks for your password or
   authenticator code again; the controller re-inspects every checkout and
   refuses a preview it did not make.
4. Select **Queue it** (with a reason) to record the environment's parts; no
   work starts.  Later, open the environment under **Your environments** and
   select **Start ready parts**.  The controller judges every request again and
   keeps it in the audit record.

What stays at the command line: `environment inspect --directory` of a local
path and the `--registry`/`--policy` alternative files.  The page does the same
operations from the controller's own registry and policy, so no path or
outside file is ever accepted over the network.  `environment show` and
`environment authority` are reads that the page covers.

## At the command line

Set these shell variables to your own paths:

```sh
REGISTRY=/path/to/repository-registry.json
POLICY=/path/to/environment-policy.json
ONE=/path/to/repo-one
TWO=/path/to/repo-two
```

Inspect the selected, registered, clean checkouts:

```sh
forgecommand environment inspect \
  --directory "$ONE" --directory "$TWO" \
  --registry "$REGISTRY" --policy "$POLICY" > inspection.json
```

Build the read-only preview:

```sh
forgecommand environment preview \
  --inspection inspection.json --policy "$POLICY" > preview.json
```

To edit, write an editable proposal (scopes/checks must already be granted by
the registry):

```sh
printf '%s\n' '{"risk":"HIGH","acceptance_criteria":["tests pass","reviewed"]}' > changes.json
forgecommand environment edit \
  --preview preview.json --changes changes.json --policy "$POLICY" > edited-preview.json
```

Confirm only after checking the rendered result.  Confirmation re-inspects all
checkout facts inside the controller transaction and prepares an immutable,
prepared-only saga:

```sh
forgecommand environment confirm \
  --preview edited-preview.json --registry "$REGISTRY" --policy "$POLICY" \
  --actor "$USER" --reason "operator reviewed environment preview"
```

Render the canonical preview at any point:

```sh
forgecommand environment show --preview edited-preview.json
```

The preview must say `candidate_state: NOT_CREATED` and
`integration_state: NOT_CREATED` (with null SHAs).  Those are truthful facts:
no candidate, integration worktree, branch, task, plan, attempt, lease, claim,
publication, or remote action exists yet.  Confirming prepares contract and
host-binding evidence only; execution is a later, separately authorized slice.

If a checkout becomes dirty, its base/ref changes, the registry or policy facts
change, or the proposal asks for an ungranted scope/check, stop and inspect
again.  Do not hand-edit IDs or digests; every envelope is immutable and
digest-bound.

## A part can run on another machine

After you queue and start an environment, a part can run on another machine
that an administrator approved, for example `machine-b`.  The controller picks
the machine, and only one that is ready and allowed to work on that repository.
The part is never sent to a machine that does not qualify.

What goes to the machine: the part's task packet and the files the part needs.
If the machine is not marked `managed`, the plan's description stays on the
controller, and the part gets a short note saying so.  It then works from the
objective and the acceptance criteria.

What stays on this controller: the environment itself, the check catalog, the
review, your approval and the record.  When the machine finishes, the
controller fetches the result and judges it here.  The machine never approves
its own work.

If the machine is lost while it runs a part, the part stops for a person. The
words name the machine and the part. For example:

> The machine machine-b stopped answering while it ran part a-api. ForgeCommand has not restarted it. Check the machine, then choose what to do.

The same stop happens after ten minutes of silence. If the machine stopped the
work itself after it lost contact, the first sentence reads "The machine
machine-b stopped part a-api by itself after it lost contact."

ForgeCommand never restarts the part or sends it to another machine on its own.
You decide. Check the machine, then choose what to do with the part.

If the finished result cannot be brought home, the part waits and the controller
tries again. After repeated failures it asks a person and names the command to
run once the cause is cleared. If the machine is no longer approved, its result
is not fetched, and the step waits for you to retry it on another machine or
cancel it.
