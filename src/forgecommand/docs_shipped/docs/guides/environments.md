# Environments

Administrators use the **Environments** page, in the sidebar, to plan work that spans one or more registered repositories, check its limits, confirm it and start it.

## What an environment is for

An environment is one plan for work in those repositories. For each repository it records which folders may be changed and which checks must pass. It also records the acceptance criteria, the risk level and any order between the repositories.

Use it when a change reaches across several repositories and you want to approve the limits of that work before anything runs. If you would rather describe the work in your own words and have it planned from that, use [Ask for work](ask-for-work.md). An environment's plan comes from the repositories and the controller's policy, and you adjust it by hand.

## Before you start

- Sign in as an administrator, then [start an admin session](admin-page.md#admin-session) on the Admin page. Every step below needs one. It ends after 15 minutes without an admin request, so start it before you draft. The Environments page says so at the top of **New environment**, beside **Queue it** in the list and above **Start ready parts**, and reports whether a session was active for your sign-in when the page last checked. Its link opens the Admin page in a new tab. A draft is lost if you leave the Environments page, so use that link, or open Admin in another tab, while you have one.
- Every registered repository, including those you will not choose, must be on its registered branch. The ones you choose must also have no uncommitted changes.
- All registered repositories must use the same policy profile.
- Each repository you choose needs a check in the check catalog. Unless your installation is set up with other names, it is called by the repository ID, a slash and `controller`, for example `example/project/controller`. Add it on the Admin page under [Policies and retry rules](admin-page.md#policies-and-retry-rules): open Checks, then choose Add a check.
- Unless your installation is set up otherwise, an environment may change only the `src` folder of each repository.

## What draft, confirm, queue and start mean

| Step | What it changes | Does work start? |
|---|---|---|
| Draft | No repository or environment changes. The controller reads the repositories and returns a plan to this page. The audit record keeps IDs and digests, not the plan. | No |
| Confirm | The controller records the plan as its authority for those repositories. | No |
| Queue | The controller creates one task for each repository in the plan. | No |
| Start | The page records a request. On a later pass the controller starts the parts that are ready. | Yes |

A part is one entry in the plan, usually the work for one repository. A digest is a fingerprint of the exact plan, so any change to the plan gives it a new one.

## New environment

1. Under **Repositories (registered with the controller)**, tick the repositories you want. You cannot tick a repository that is unusable right now; the reason is under it.
2. Optional: type a description of up to 2000 characters. Each part receives it with its task, so say here what you want done across the repositories. Anything that looks like a password, key or token is replaced before the text is kept, and the replacement can make it longer. A description over the limit is refused with its length, so shorten it and put the detail under Acceptance criteria. The controller keeps the description with the plan you confirm, and applying changes to the draft keeps it as you typed it. To change it, draft the plan again.
3. Select **Draft the plan**.

## Review and change the draft

The draft shows the plan digest, the number of repositories and parts, the risk, and each repository's scopes (the folders it may change) and checks. A new draft has one part for each repository, medium risk and no order between the parts.

> **Note:** The draft exists only in the open page. Reloading or leaving the page loses it. Draft again; drafting changes no repository.

You can change these:

- Risk: low, medium, high or critical.
- Acceptance criteria, one per line. Keep the lines the controller put there and add your own under them. Each part receives the whole list, so say here what must be true when the work is done. A line can be up to 512 characters.
- **Scopes it may change** and the checks it must pass, for each repository. You can remove from what the draft offers, but at least one of each must stay ticked.
- The box of graph fields as JSON, for the parts and their order. To make the part for `example/web` wait for the part for `example/api`, replace the empty `edges` field with the following, then apply. Part names are usually `repo-` followed by the last piece of the repository ID.

```json
"edges": {"repo-web": ["repo-api"]}
```

Then select the button under the form that applies your changes. The controller checks the repositories again, rebuilds the plan and gives it a new digest. After that, the order appears in each part's `depends_on` list and the `edges` field is empty again.

> **Note:** While the form holds changes that are not applied, the confirm button (**Confirm with your password or code**, or the shorter label your account shows) sends nothing and tells you so. Select **Apply the changes** to keep them. **Discard the draft** throws away the whole draft. **Refresh** leaves the form as you left it.

If you select **Draft the plan** while the draft has changes that are not confirmed, applied or not, the page asks first and sends nothing. It says that a new draft replaces the one below and drops those changes. Select **Keep the draft** to go on working on it, or **Replace the draft** to draft again.

While the page is drafting, applying changes, confirming or queuing, its text boxes and checkboxes are paused and the page says so. Whatever you typed stays as it was, and the boxes work again when the request finishes, whether it succeeded or not. If you try to leave the page while the draft has unconfirmed changes, your browser asks before it lets you go.

## Confirm

1. Type a reason of 1 to 500 characters. It is kept in the audit record.
2. Type your password, the code from your authenticator app, or both if your account has both. The controller checks them to make sure it is you. The page sends them once and does not keep them.
3. Select **Confirm with your password or code**. The button names only what your account has: "Confirm with your password" or "Confirm with your code".

The controller reads the repositories again and refuses a plan that no longer matches them or its policy. If it accepts, it records the plan. Nothing starts.

An account with neither a password nor an authenticator cannot confirm here, and the page says what to do:

- An account with its own sign-in: ask an administrator for a one-time setup code. Select the link under the message, which opens the sign-in page in a new tab, and [sign in with the setup code](sign-in.md#sign-in-with-a-setup-code) to choose a password. Go back to the first tab, select **Refresh**, then confirm. The draft stays in the page.
- An account that signs in through an identity provider: it cannot be given a password or an authenticator in ForgeCommand. Ask an administrator whose account has one to draft the plan on their own **Environments** page and confirm it. Your draft does not move to their page.

The command `forgecommand environment confirm` cannot take the draft in your page. It confirms only a preview made at the command line.

**Discard the draft** throws the draft away without confirming it.

## Confirmed

This box appears after a confirmation. Keep the reason for queuing that is filled in, or write your own, then select **Queue it**. Queuing creates the tasks and opens the environment's detail. A part that is not repository work shows **Cannot start**.

If you do not queue it here, the environment is listed under **Your environments** with its own **Queue it** button. While the page stays open, that button sends the reason you typed in this box, if you typed one.

## Your environments

Queued environments come first, the most recently queued at the top, up to 50 of them. The confirmed environments that are not queued follow, the most recently confirmed first, up to 100 of them, however many environments are queued. If there are more, the list says how many older ones are left out. They can appear when listed ones are queued, and one that is never queued stays out.

A confirmed environment that is not queued says so on its row. Select **Queue it** on that row to record its parts, or use the command `forgecommand environment execute`. Nothing has started until you ask for the parts to start.

Under the list, a line may say that some confirmed environments can never be queued, so they are not listed. A confirmation recorded without a check catalog can never be queued. Nothing needs doing about it.

Another line may say that some confirmed environments cannot be queued because the checks the controller offers changed after they were confirmed, so they are not listed either. Draft and confirm each one again, or put the checks back as they were. When the checks match again, the environment is listed and can be queued.

Each row has a state, the full ID and a time: when it was queued, or when it was confirmed if it is not queued. The detail of an environment shows when it was queued. The first 12 queued environments in the list also show how many parts have finished. Select **Open** on any other queued one to see its parts.

| State | Meaning |
|---|---|
| Confirmed, not queued | Confirmed. Queue it to create its parts. |
| Started | The environment has been queued. Its parts may not have started, and some may have been canceled one at a time. |
| Completed, no change | It finished with nothing to change. |
| Finished, some canceled | Every part has finished, and at least one was canceled. Nothing more will start. |
| Canceled | Every part that has a task was canceled, or the whole environment was canceled at once. None of its parts will start. |
| Not read yet | The list did not carry this environment's state. Open it to read the state. |

To see new progress, select **Refresh**. The page does not update on its own.

## Environment detail

**Open** shows the parts in the order they depend on each other, with what each one waits for. **Close the detail** hides it.

| Part state | Meaning |
|---|---|
| Queued | Waiting to start, for the first time or again after a repair. |
| Running | A worker has the part. |
| Run ended | The worker's run has ended, but the part is not finished: the environment has not recorded how the run turned out. |
| Not finished | The part is neither waiting to start nor shown as running, for example because its task stalled. Look for the task on the Agent Map. |
| Cannot start | Something it needs is missing. The part says what, where the controller knows. |
| Checked, no change | Its checks found nothing to change. |
| Needs your approval | Its change waits for your decision on the [Review page](review-page.md). |
| Accepted | The part was accepted. |
| Repairs used up | It failed again after its one repair. |
| Canceled | Its task was canceled. |
| Unknown | The controller does not know its state. |

The progress line counts finished, canceled and queued parts, for example "0 of 4 parts finished, 1 canceled, 3 queued."

To start work, give a reason in the box and select **Start ready parts**. The button is there while the environment is started and at least one part is **Queued**, **Running**, **Run ended** or **Not finished**. The controller starts nothing unless the environment is **Started**, and it starts only parts that are queued. The command `forgecommand environment advance` follows the same rule. A reason you type stays in the box when you select **Refresh** or close and reopen the detail, until it is sent or you leave the page. The controller chooses the parts; you cannot pick them. A part that depends on others waits until they have finished and been accepted. A request that is already waiting is not recorded twice.

The controller handles one start request on each pass. Select **Start ready parts** again after parts have had time to finish: that lets the controller read their results and start the parts that were waiting for them. Under the progress line, the page says when a start was requested and what the last pass did.

**Open the task on the Agent Map** opens the map with that task's details showing. If the map's current work does not include the task, for example because it was accepted or canceled, the map changes its Show list to History and looks through the last 89 days. If the task is not there either, the map says so. It may not be shared with you, it may not have changed in those days, or the map may be too full to show it.

## Read an environment from a program

`GET /api/v1/environments/<execution id>` returns what the detail shows. Only an administrator who is signed in may read it. `GET /api/v1/environments` returns the list, where each queued environment has its `state`. The answer has the usual `schema_version`, `data` and `meta` fields. `limit` and `offset` page the parts and the events.

`data` holds these fields:

| Field | What it holds |
|---|---|
| `execution` | `execution_id`, `environment_id`, `saga_id`, `spec_digest`, `recorded_at`, the environment's `state` and its `event_head`. |
| `nodes` | The parts, one object each, described below. |
| `nodes_has_more`, `nodes_next_offset` | Whether more parts follow, and the `offset` that reads them. The offset is `null` when none follow. |
| `events`, `events_has_more`, `events_next_offset` | The environment's events, paged the same way. |
| `advance_request` | The start request note, or `null`. It has `state`, `at` and `words`, and `by` while a request waits. |

The environment `state` is one of `STARTED`, `COMPLETED_NO_CHANGE`, `CANCELED` and `FINISHED_SOME_CANCELED`. The page shows the last one as "Finished, some canceled". The controller works it out from the parts and does not store it. It reads `FINISHED_SOME_CANCELED` when every part is over, at least one was canceled by itself and at least one was accepted. An environment recorded before this state existed reads the same way. If the environment has more than 128 parts or events, the read is refused with "environment execution exceeds dashboard bound".

Each part in `nodes` has these fields:

| Field | What it holds |
|---|---|
| `node_id`, `node_kind`, `member_id`, `repository_id`, `base_sha`, `task_id`, `dependencies_digest` | Who the part is and the task it created. |
| `depends_on` | The `node_id` of each part it waits for. |
| `state` | The part's state, for example `QUEUED`, `ACCEPTED`, `CANCELED` or `UNSATISFIED_PRECONDITION`. |
| `blocker` | What blocks the part, or `null`. |
| `event_head_id` | The ID of the part's latest event, or `null`. |
| `progress` | Present when the part's task has moved on while the part still reads `QUEUED`: `RUNNING`, `RUN_ENDED` or `NOT_FINISHED`. These are the page's Running, Run ended and Not finished. |
| `waiting` | Present on a queued part that has not started: `true` if something holds it back, `false` if it is ready to start. |
| `why` | The words the page shows beside `progress` or `waiting`. |
| `cancel` | Present on a part that was canceled by itself or because a part it waited for was canceled. |

A queued part has either `progress` or `waiting`, never both. A part that has not been queued, or has left the queue, has neither.

`cancel` has three fields. `code` is `PART_CANCELED` when someone canceled the part's own task, and `DEPENDENCY_CANCELED` when the controller canceled it because a part it depends on was canceled. `canceled_because_of` is the `node_id` of that part, and `null` for `PART_CANCELED`. `reason` is the reason that was recorded, shortened and with secrets replaced, or `null`. For `DEPENDENCY_CANCELED` it is the sentence the page shows. A part canceled together with the whole environment has no `cancel` field.

The detail read does not carry the environment's description. It is part of the plan: the draft and the confirmed preview hold it as `description`, and each part's task packet receives it as `environment_description`.

This excerpt is the shape of one canceled part and the part that waited for it:

```json
[
  {
    "node_id": "repo-sample-api",
    "state": "CANCELED",
    "depends_on": [],
    "cancel": {"code": "PART_CANCELED", "canceled_because_of": null, "reason": "Not needed for this release."}
  },
  {
    "node_id": "repo-sample-worker",
    "state": "CANCELED",
    "depends_on": ["repo-sample-api"],
    "cancel": {"code": "DEPENDENCY_CANCELED", "canceled_because_of": "repo-sample-api", "reason": "Canceled because a part it depends on was canceled."}
  }
]
```

## Withdraw a start request

While a start request waits for the controller, the detail shows **Withdraw the request**. Give a reason of 1 to 500 characters and select it to take the request back before the controller acts on it. The button is gone once no request is waiting.

At the workstation, the command does the same:

`forgecommand environment withdraw EXECUTION_ID --actor NAME --reason TEXT`

`EXECUTION_ID` is the environment's ID, `execution-` followed by 48 hexadecimal characters. `NAME` is only a label, kept in its own audit entry. The withdrawal is recorded as the account that owns the controller's state folder, and the other `forgecommand environment` commands that take `--actor` work the same way. Only the reason's digest is recorded.

The answer is one of these:

| Answer | What it means |
|---|---|
| Withdrawn. The start request was removed before the controller acted on it, so nothing was started. | The request is gone. Ask again when you want parts to start. |
| The controller already took this start request at a time it names, so it cannot be withdrawn. Parts it started keep running; cancel a part's task to stop it. | The controller was first. See [Cancel one part](#cancel-one-part). |
| No start request is waiting for this environment, so nothing was withdrawn. | Nothing changed. |

Withdrawing needs an admin session on the page. It works while Pause dispatch, Drain workers or Emergency stop is on, because it starts nothing. Each withdrawal is kept in the audit record as `ENVIRONMENT_ADVANCE_WITHDRAWN`.

## Cancel one part

To stop one part, cancel its task on the [Agent Map](agent-map.md#act-from-the-map). Only that part is canceled. The environment stays **Started**, its other parts keep running, and the detail says "One part was canceled. The environment keeps running, and its other parts can still start."

Once every other part has finished, the environment reads **Finished, some canceled** and the detail says "One part was canceled. The other parts have finished, so nothing more will start." That happens when every part with a task was accepted, checked with no change, canceled or used up its repairs, at least one was canceled and at least one was accepted or checked with no change. A part that waits for your decision on the Review page keeps the environment **Started**. The list shows this state, and the detail read and `forgecommand environment execution-status` give its code, `FINISHED_SOME_CANCELED`.

A part that waits on the canceled part, directly or through other parts, cannot run. Its row says so, for example "It waits on a canceled part (a-api), so the controller cancels it the next time it starts parts." The next time the controller starts parts, it cancels that part with the words "Canceled because a part it depends on was canceled." Its row then says "Canceled because the part it waited on, a-api, was canceled." The controller does not cancel a waiting part whose task is held, so the environment cannot finish until someone cancels that task. Cancel it with Cancel the task in its menu on the [Agent Map](agent-map.md#act-from-the-map), or run `forgecommand task cancel` with the task id.

The detail read and `forgecommand environment execution-status` add a `cancel` field to a part canceled on its own. Its `code` is `DEPENDENCY_CANCELED` when the controller canceled the part because a part it waited on was canceled, and `PART_CANCELED` when someone canceled the part's task. `canceled_because_of` names the part it waited on, or is null, and `reason` holds the recorded reason, cut to 200 characters. A part canceled with the whole environment, or before parts could be canceled one at a time, has no `cancel` field.

When every part that has a task is canceled, the environment reads **Canceled** and the detail says "The whole environment was canceled. None of its parts will start." An environment that was canceled as a whole reads the same way. You cannot resume a canceled environment; draft a new one.

When the controller checks whether anything is left to start, a canceled part counts as finished. Once nothing is left, a start request is refused with "This environment has finished or was canceled, so there is nothing left to start and nothing was requested."

Each part is published on its own. A part that was accepted and approved can still be published after another part is canceled, including when the environment reads **Finished, some canceled**. A canceled part cannot be published.

## Stop or undo

- A draft: select **Discard the draft**, or leave the page. The draft exists only on this page until you confirm it, so discarding it leaves nothing stored.
- A confirmed or queued environment: it cannot be deleted, and the page cannot undo the confirmation or the queuing. The controller keeps the confirmation and its audit history whole, so the environment stays in the list. If you never ask for a start, its parts do not start.
- A start request: select **Withdraw the request** before the controller takes it. See [Withdraw a start request](#withdraw-a-start-request).
- New starts: Pause dispatch, Drain workers and Emergency stop, described in [Read the status page](read-status.md), stop new work from starting, here as elsewhere. A start request is refused while one of them is on.
- A task: on the [Agent Map](agent-map.md#act-from-the-map), hold it to keep it from starting, or cancel it. Canceling a task cancels that part and the parts that wait on it, as described in [Cancel one part](#cancel-one-part). To stop the whole environment, cancel every part's task.

## Refusals you may meet

| What happened | What to do |
|---|---|
| A repository is not on its registered branch, has uncommitted changes or cannot be read. | Fix that checkout, then draft again. |
| A check is not in the check catalog. | Add it as described in [Before you start](#before-you-start), then draft again. |
| The repositories or the policy changed since the draft, or the checks changed since you confirmed. | Draft and confirm again. An old confirmed environment stays in the list. |
| Queuing says a check the environment uses is no longer in the check catalog. | Nothing was queued. Add the check back as described in [Before you start](#before-you-start), then draft and confirm again. |
| Queuing says a check does not fit its repository. | Nothing was queued. Fix the check the message names, using the command it gives. Drafting again will not help until then. |
| The controller has no check catalog when you confirm. | Nothing was recorded. Add the checks as described in [Before you start](#before-you-start), then draft and confirm again. |
| Queuing says the environment was confirmed without a check catalog. | It can never be queued. If the controller has no checks yet, add them as described in [Before you start](#before-you-start). Then draft and confirm again: the new draft gets a new environment ID. |
| The page says this exact plan is already recorded as an environment, and names it. | Someone confirmed the same plan before, so nothing was changed. Open that environment in the list, or select **Queue it** on its row if it is not queued. To record another environment, change the plan, for example its parts or their order, then draft and confirm again. If the page says the stored record does not match the plan, ask an administrator to check that environment's record. |
| The page says this plan is already confirmed from another draft. | A draft that differs only in its description is the same plan, and the confirmed environment keeps the description it was confirmed with. Use that environment, or change the parts or their order and draft again. |
| The controller's own acceptance criteria were removed. | Put them back and apply again. |
| A password or code was not accepted. | Nothing was confirmed and you are still signed in. An account with only a password sees "That password was not accepted", and one with only a code sees "That code was not accepted". An authenticator code works once, so wait for the next one, and check that your authenticator shows the code for ForgeCommand and that this device's clock is right. |
| You are told to start an admin session. | [Start one](admin-page.md#admin-session). |
| This device cannot send the draft back. | A large plan needs a device that has the `work:submit` permission. |
| A start request was dropped. | It waited too long (24 hours unless your installation sets another limit), the person who asked is no longer an administrator, or the environment had finished. Ask again if there is still work to start. |

A queued part can also say why it is waiting: a paused project or a held task, a pause, drain or emergency stop, a repository that moved from the commit you confirmed, a check that changed or was removed since you confirmed, or no qualified and healthy model server for it. For a model server with no current qualification, use Requalify on the Status page, or run `forgecommand qualification run --endpoint ENDPOINT_ID --actor NAME --reason TEXT --activate` with the model server's endpoint id, your name and the reason.

A part can also wait on the machine that serves its model: if that machine is switched off, unreachable, missing a tool, or not allowed this repository or network zone, the part says which and to ask an administrator. `forgecommand machine readiness --machine-id ID` says more about a machine. A machine that is running as many steps as it may starts the part when one of them ends.

If the page has no words for the reason, it says so and shows the code, and an administrator can look it up. For a removed check, add it back and then draft and confirm again. If the part says the stored records disagree about the policy, ask an administrator: drafting again does not help. Keep each repository on its confirmed commit until its part has started.

## Sign in needed

The page shows this when you are not signed in or your sign-in has ended. Select **Sign in with your password**. See [Sign in](sign-in.md).

## This page is for administrators

The page shows this when your sign-in is not an administrator's. Nothing about any environment is shown. Ask an administrator, or go back to Work.
