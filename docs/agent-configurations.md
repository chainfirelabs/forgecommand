# Agent configurations

An **agent configuration** is a small, versioned record that narrows what an existing agent adapter is given: extra instructions, a smaller set of skills, lower limits, or one named model. It is for the operator who wants the planner to plan in smaller steps, or a worker to keep each change short, without changing any policy.

It is **off by default**, it can only narrow, and with it off everything runs exactly as it did before (decision D-089).

## What a configuration can and cannot do

A configuration can:

- add **instructions** (plain text, at most 4,000 characters) that the agent reads as a labeled section ranked **below** the repository's own instruction files (for example `AGENTS.md`) and below ForgeCommand's policies;
- choose **a subset of the skills** the skill rules already allow for the task (a worker only: the planner and the reviewer are given no skills);
- **lower** a worker's runtime limit, never raise it (a turn limit and a context limit are accepted and recorded, but a worker runtime does not read them yet, so they are listed as **not applied**: "the worker runtime does not read this limit yet");
- name **one model**: for a worker, the endpoint the task would use anyway and that is exactly qualified for the role; for the planner and the reviewer, one connection of the job list that passes the same qualification check the job lists use (registration is refused otherwise, and when no Fleet is active);
- record **tool-server references** (`mcp_refs`). These are checked and recorded, and they are **recorded only: tool connections reach an agent through the connections assigned to its task, through the controller's tool gateway**.

A configuration can never change the sandbox, the network, the tools, secrets, identity, approvals, the repository's write scope or required checks, or the planner's isolation. A file that names any of these is refused, and so is a `hooks` key (no adapter loads hooks from a configuration). A configuration cannot add a skill the skill rules do not allow, cannot name a model that is not qualified, and cannot raise a limit.

## Set it up (works with no network)

Everything below runs at the controller's own command line and uses no model and no network. Write the instructions as a plain text file, then register the configuration with flags; you never write JSON:

```bash
echo "Prefer small, reviewable steps and say what you skipped." > instructions.txt
forgecommand agent-config register --id careful-planner --adapter planner-reviewer --description "Plan in small, reviewable steps" --instructions-file instructions.txt
```

Choose it for a project, and switch the feature on:

```bash
forgecommand agent-config select careful-planner --project example/forgecommand
forgecommand settings set agents.configurations_enabled on
forgecommand agent-config list
```

The guided flags are:

- `--id ID`, `--adapter planner-reviewer|worker` (the adapter is needed for a new id), `--description TEXT`;
- `--instructions-file FILE` (UTF-8 text), `--skill NAME` (repeat for more), `--model NAME`;
- `--runtime-limit SECONDS`, `--turn-limit N`, `--context-limit N` (worker only);
- `--role ROLE` (repeat), `--offline-required`, `--project REPOSITORY` (repeat, limits the configuration to those repositories).

Using an id that is already registered writes the next version: it starts from the stored content, each flag you give replaces that field, and `--remove FIELD` drops one (`instructions`, `skills`, `model`, `limits`, `roles` or `projects`; removing `projects` makes it available to every repository). An existing configuration cannot change its adapter: register the new one under a new id. Before asking y/N the command shows the id, version, adapter, roles, scope, fields, the first 16 characters of the digest and how many characters the instructions hold (never the text). The result is checked exactly as a file is.

For a script, the same configuration can be registered from a JSON file with `--file` (not together with the flags):

```json
{
  "id": "careful-planner",
  "description": "Plan in small, reviewable steps",
  "adapter": "planner-reviewer",
  "configuration": {
    "instructions": "Prefer small, reviewable steps and say what you skipped."
  }
}
```

```bash
forgecommand agent-config register --file careful-planner.json
```

Each command shows what it will change and asks y/N (add `--yes` in a script). Registering and choosing apply nothing by themselves: until the feature is switched on, no configuration is applied, whatever is registered or chosen.

A worker configuration looks like this:

```json
{
  "id": "tidy-worker",
  "description": "Keep each change small",
  "adapter": "worker",
  "compatibility": {"offline_required": true},
  "configuration": {
    "instructions": "Keep each change small and list anything you left out.",
    "skills": ["example-skill"],
    "limits": {"turn_limit": 8, "runtime_limit_seconds": 1800}
  },
  "scope": {"kind": "projects", "projects": ["example/forgecommand"]}
}
```

The file is checked strictly. Nothing is ignored: an unknown field, or a setting the adapter does not accept, is refused with the reason and what to do.

| Field | planner-reviewer | worker |
| --- | --- | --- |
| `instructions` | yes | yes |
| `skills` | no | yes (a subset of what the skill rules allow) |
| `limits` | no | yes (`runtime_limit_seconds` is applied, lower only; `turn_limit` and `context_limit` are accepted and recorded as not applied yet) |
| `model_ref` | yes (a qualified connection on the job list) | yes (the endpoint the task uses, exactly qualified) |
| `mcp_refs` | recorded only | recorded only |

## How one is chosen

For a piece of work the controller looks, in this order, for a configuration chosen for that adapter and role:

1. **explicit**: chosen for one task (`--task`) or one request (`--request`);
2. **project**: chosen for the repository (`--project`);
3. **task type**: chosen for the step's type (`--task-type`).

The first one found wins. If none is found the work runs as it does without configurations. `explain` shows the answer and everything that was looked at, and calls no model:

```bash
forgecommand agent-config explain --adapter worker --repository example/forgecommand --task-type implementation
```

To remove a choice: `forgecommand agent-config select --project example/forgecommand --clear`.

## What a worker is given

When an attempt is created, the controller freezes the **effective configuration** into the task packet: which configuration and version were chosen and why, what was applied, what was only recorded, and what was not applied and why. The packet is the controller's record of what the worker was given, so a later change never alters an attempt that exists; the next attempt chooses again. The manifest has its own digest, recorded in the attempt's audit entry and in the runtime configuration digest. It is never the effective-policy digest.

The instructions are never written into the working copy. They are part of the task the agent is shown, under a label that says they rank below the repository's own instruction files and below every rule of the task. When the task's cloud decision allows a route that could reach the cloud, the text passes the same redaction as the planner's; on a local-only route it is kept as written.

A job keeps the configuration it was dispatched with. If the switch is turned off after dispatch, that job's accept answer still carries its configuration (no change in the middle of a run); a job dispatched after the switch went off gets none.

## What the planner and the reviewer are given

The planner and the reviewer receive the instructions as one labeled section of their input. If a cloud route could carry the request, the text passes the same redaction as the rest of the request first. Each use is audited (`AGENT_CONFIGURATION_SELECTED`) with the configuration's id, version and digests, never the instruction text. The planner's isolation flags are not touched.

## A configuration that cannot be honored

A worker is given a configuration only when it **advertised** that it honors one, or when it is the controller's own sandboxed runtime. A worker that did not (an older worker, or a runtime that cannot be given one) is never sent a configuration that it would ignore. The task is **stopped** with a plain explanation and what to do, for example clear the choice or update the worker. Nothing is dropped silently.

A project can choose to run the baseline instead:

```bash
forgecommand agent-config select --project example/forgecommand --fallback-to-baseline on
```

The record of that attempt says `fallback_to_baseline` and why. The same applies when a named model is not on the planner's list, is not the model a worker task would use, or is not qualified at that moment.

## Versions, rollback and audit

Registering the same id again with different content makes the next version; the same content makes no new version. Earlier versions stay readable:

```bash
forgecommand agent-config show careful-planner --version 1
forgecommand agent-config rollback careful-planner --to-version 1
```

A rollback reaches only versions kept within the newest 1,000 settings changes; an older version cannot be restored this way, and the refusal says so. It writes the content of the older version as a **new** version; the history is never rewritten. It is checked again by today's rules, so a model that is no longer qualified blocks it. Every change is one new version of the settings document, audited with who made it and why.

## If a stored configuration was altered outside ForgeCommand

If a stored configuration was altered outside ForgeCommand (its content no longer matches its digest), settings refuse to load until it is fixed or restored, the same as for any invalid stored setting: nothing is applied and nothing is guessed. Restore the controller database from a verified backup, or import a settings export taken earlier, then register the configuration again.

## Limits

At most 16 configurations are kept; instructions are at most 4,000 characters; one record is at most 6 KB; at most 64 choices are kept. A new id beyond the 16th is refused; reuse an existing id (it becomes its next version).

## What is not applied yet

- **Tool-server references** are validated and recorded only; a tool connection reaches an agent through the connections assigned to its task, through the controller's tool gateway.
- **Hooks** are not part of a configuration. They will follow the approval rule for skill scripts in a later package.
- **Planning across a group** of repositories does not use a configuration.
- **Workers started through a cluster or a forced command** do not advertise support yet, so a configuration chosen for them stops the task (or runs the baseline when the project opted in).
- **Optimization and measurement** of configurations are not part of this package; choosing is by a person, and nothing ever calls a model to choose.
