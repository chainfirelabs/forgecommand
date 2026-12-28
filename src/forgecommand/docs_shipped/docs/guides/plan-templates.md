# Let an automation submit work (plan templates)

A program such as a scheduled script or a build service can ask ForgeCommand for work. This guide is for the administrator who decides what it may ask for without a person approving each plan.

## Plan templates

A plan is ForgeCommand's list of the tasks it will run for one request. Normally a person reads it and confirms it before anything starts. A plan template is a set of limits that a person confirms once, in advance, for one automation. When the automation asks for work and the plan stays inside those limits, ForgeCommand confirms the plan itself.

Use a template for work that comes back often and that you can describe tightly, such as a scheduled update of the files under `docs`. For a one-off piece of work, [ask for it yourself](ask-for-work.md).

A template names one automation and either one registered repository or one repository group. It does not start any work or give anyone an access token.

## What the automation needs

An automation principal is the name ForgeCommand knows a program by. People have their own kind of principal, and a template cannot be made for a person. Before the program can use a template, it needs these:

- A principal of the automation kind. Issuing its first token creates it, and its kind never changes.
- An active access token with the `job:submit` scope. Add `read` so it can follow its jobs. A token lasts from 60 seconds to 366 days.
- A template confirmed for that principal.
- A way to reach the controller's authenticated listener, which an administrator turns on when starting the service.

Run this at the command line on the computer that runs the controller. The token is printed once, so give it to the program then and keep it secret.

```bash
forgecommand token issue --principal example-automation --kind automation --scope job:submit --scope read --expires-in 30d
```

The program then sends jobs. A job names the template, says in 1 to 4,000 characters what should be done, and states a risk level. The full reference for people writing such a program is the Jobs API, the file `docs/jobs-api.md` in the source tree. It is not on the Docs page.

## What a template limits

| Limit | What you set |
|---|---|
| Automation principal | One automation principal. Its name has up to 128 letters, digits and `. _ : @ -`, starts with a letter or digit, and does not start with `local:`. |
| Where | One registered repository, or one repository group. |
| Highest risk | `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`. |
| Paths the work may change | 1 to 50 paths or patterns, relative to the repository root, such as `docs/**`. Each has up to 200 characters, with no `..` and no leading `/`. The pattern `**` allows the whole repository. |
| Required checks | Up to 20, each up to 300 characters, or none. Each must be a command the sandbox can run, such as `python3 -m unittest discover -s tests`. |
| Highest capability tier | `basic`, `standard` or `advanced`: how capable a model the most demanding step may need. |
| Most tasks in one plan | 1 to 32. |
| Expiry | A time in the future, at most 366 days away. |
| Description | What the template is for, up to 500 characters. |

No field may hold a password, key or token. The whole template must also fit in 16 KiB.

A step that may change anything besides documentation has to run every required check itself. A step counts as documentation only when each path it may change ends in `.md`, `.markdown`, `.rst` or `.adoc`. By that rule `docs/**` counts as code, because it can match any file. If every step is documentation, it is enough for each required check to run on one of them.

## Who may confirm one

Confirming or revoking a template takes a person with the approve level on the repository, or on every repository in the group. If you move a template to another target, you need that level on the old one too. An automation cannot confirm or revoke a template, even its own, and neither can the emergency administrator. On the Admin page you also need to be an administrator.

## Add a template on the Admin page

1. Issue the automation its token first, as shown in [What the automation needs](#what-the-automation-needs). A template cannot name a principal that does not exist yet.
2. On the Admin page, [start an admin session](admin-page.md#admin-session).
3. Open the **Models and tools** tab, then the **Plan templates** card.
4. Select **Add a plan template** and fill in the limits. Put each path and each check on its own line. The expiry is in your local time.
5. Select **Review the change**. The preview lists what the automation may then do, with a warning if you allow the whole repository, require no check or allow high risk.
6. Confirm it.

The card then shows the template, its limits and whether it is usable. If the automation principal has no usable `job:submit` token, the card says that the template cannot start work.

## Change a template

On the card, select **Change** under the template, adjust the fields, review and confirm. This saves a new version, and the earlier version stops being usable. Send every field again, including the ones you did not touch.

You can change a template that has expired, or whose group has gained or lost a repository, to confirm it afresh. A revoked template cannot be changed, so add a new one.

## Revoke a template

On the card, select **Revoke** under the template, give a reason of up to 500 characters, review and confirm. You cannot undo this. The template stays on record.

What revoking does:

- The automation can no longer submit jobs under the template.
- A job whose plan is not yet confirmed will not be confirmed under it.

What it does not do:

- It does not cancel work whose plan was already confirmed. To stop that work, cancel its tasks on the [Agent Map](agent-map.md#act-from-the-map).
- It does not revoke the automation's token. If the token may have leaked, revoke it too, with `forgecommand token revoke` and the token ID that `forgecommand token list` shows.

## Use the command line

Run these on the computer that runs the controller. List the templates, then look at one by the ID the list shows. An ID is `pt-` and 16 characters.

```bash
forgecommand plan-template list
```

```text
1 plan template:
  <template-id> version 1: example-automation in example/project, up to LOW risk, until <expiry-date> 12:00 AM UTC, usable
```

```bash
forgecommand plan-template show "<template-id>"
```

```text
Plan template <template-id>, version 1: usable.
  For the automation principal example-automation, in example/project.
  Up to LOW risk, at most 4 tasks, at most the basic capability tier.
  It may change only: docs/**.
  Every plan must run: `python3 -m unittest discover -s tests`.
  Until <expiry-date> 12:00 AM UTC. Confirmed <confirmed-at> by <confirmed-by>.
  Description: Documentation updates
  The principal has an active access token with job:submit.
A template only bounds what the principal may submit. It starts nothing, and it is checked again every time the principal submits.
```

The limits, dates and description come from the template, so yours will differ.

A template can be usable and still unable to start work. If its automation has no active access token, both commands say the template is usable but cannot submit until the automation has one, and print the `forgecommand token issue` command that makes one.

To add a template, first ask to see the plan of the change. `--plan` changes nothing. It prints what the automation could then do, and a digest, which is a fingerprint of exactly that change. Give `<expiry-date>` as a date such as `2030-01-31`, no more than 366 days from today.

```bash
forgecommand plan-template set --principal example-automation --repository example/project --risk-ceiling "<risk-level>" --write-scope 'docs/**' --check 'python3 -m unittest discover -s tests' --max-tier basic --max-tasks 4 --expires-at "<expiry-date>" --description 'Documentation updates' --plan
```

```text
Plan: Confirm a plan template for example-automation
example-automation may then submit work without a person confirming each plan, but only:
  where: example/project
  up to this risk: <risk-level>
  changing only: docs/**
  running these checks: `python3 -m unittest discover -s tests`
  using at most the basic capability tier, with at most 4 tasks
  until: <expiry-date> 12:00 AM UTC
Description: Documentation updates

This is a new template (version 1).
Confirming this is the one time a person decides: after it, the automation principal's jobs inside these bounds start without anyone confirming their plans. Nothing outside these bounds is admitted, and revoking the template stops it at once.

This is a plan only. Nothing was changed.
Plan digest: <digest>
```

Then run the same command with `--confirm` and the digest in place of `--plan`, or run it in a terminal with neither and answer `y`. If something changed in between, the digest is refused and you make a new plan.

- Give `<risk-level>` in capitals: `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`.
- Use `--group` instead of `--repository` for a repository group.
- Repeat `--write-scope` and `--check` for each path and check.
- A date given to `--expires-at` means 00:00 UTC on that day. A date with a time and a time zone also works.
- Add `--template` with a template's ID to change that template.

To revoke one, look first, then confirm in the same way:

```bash
forgecommand plan-template revoke "<template-id>" --reason 'No longer needed' --plan
```

```text
Plan: Revoke plan template <template-id>
Version 1 of template <template-id> stops being usable at once.
example-automation can no longer submit work under it in example/project.
The template stays in the ledger, and a person can confirm a new one.
Reason: No longer needed

This is a plan only. Nothing was changed.
Plan digest: <digest>
```

## When a template does not let work through

ForgeCommand checks the template when a job is submitted, and again before it confirms the plan.

If the first check fails, the job is refused with the reason and nothing starts. This happens when the template is revoked or expired, names another principal, or allows less risk than the job asks for. It also happens when the person who confirmed it no longer holds the approve level or has a disabled account, when the repositories in its group changed, or when the automation has no active `job:submit` token.

If the plan goes outside the limits, or the template has stopped being usable by then, the plan waits for a person with the approve level to confirm or discard it. A plan waits in the same way if it replaces an earlier plan, creates a new project or works in a person's own folder, because a template never confirms those.

Confirming a plan does not approve its changes. Changed work that needs a person's approval still waits for it, and a high-risk plan a plan template confirmed holds its tasks until an administrator releases it. A high-risk plan a person confirmed starts on the controller's next scheduling pass. Nothing is pushed, merged, published or deployed by a job.

## A high-risk job confirmed by a template waits for an administrator

When a template confirms a plan at HIGH or CRITICAL risk, nobody has read the plan, so ForgeCommand holds every task of it. The Agent Map shows each as held, and none starts until an administrator releases the plan. A plan that a person confirmed has no such hold and needs no second approval. Holds that a person put on other tasks stay in place after a release.

An administrator can release the plan in either of two ways.

- On the Agent Map, open a held task and choose Release plan…. Type a reason and your password or authenticator code. You need a live admin session; anyone else sees a note that the tasks are held and who can end the hold: an administrator releasing the plan, or a person confirming a corrected plan for the task.
- On the command line, run `forgecommand plan release-hold PLAN_ID --reason "why you read it"`. It prints the plan, its tasks, the template and the exact command to confirm, and exits with status 4 because nothing changed yet. Run that command, which ends in `--confirm` and a digest of the held tasks, to release the plan.

The release is recorded with your reason, one entry for each task and one for the plan. Running it again when nothing is held changes nothing.

A person can also end the hold on one task by confirming a corrected plan for it. The confirmation lifts the template's hold on that task and stops what remains of it, and its partial work is kept. The audit record names the person, the plan and the confirmation. A template never confirms a corrected plan, and an automation or its token never lifts this hold.

`task release-hold` refuses this hold. Its message says that an administrator's release of the plan lifts it, and so does a person confirming a corrected plan for the task.
