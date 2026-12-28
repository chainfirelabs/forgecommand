# Qualify, activate and roll back the agent tool

Use this page to qualify a new agent tool, activate it, go back to the previous one, and read the reason codes ForgeCommand gives when a tool is refused. It is for the person who runs the install. It covers the program that does the work of a task and the commands that change which copy of it runs.

## Active, candidate and previous

The agent tool is the command-line program that does the work of a task. ForgeCommand identifies it by three facts: its adapter (`omp-acp` for the controller-run agent path), its version (read from the program, never typed in) and its sha256 (a fingerprint of its exact bytes). ForgeCommand keeps its own copy of each tool under `<state root>/agent-tools/<sha256>/` (the state root is `--root`). Work runs only from a copy named by a usable qualification record, never from the program named in `config/controller.json`. That configured path is only a source to copy from. A qualification run copies it only when its bytes are not already stored, so running again writes nothing new. The store is private to the service user: a copy that someone else could change is refused.

Each tool is in one of three states.

- Active: a tool named by the qualification records of the active Fleet that still pass every check. Work runs on these, from the stored copy.
- Candidate: the configured source, when its bytes are not an active tool. It is available but not qualified, and it never runs work. A self-updating tool that replaces its own file becomes a candidate. Running work is not touched, because each run uses the stored copy it started with.
- Previous: the tools named by the activation before the newest one. They are shown as evidence only. They are what `agent-tool rollback` goes back to.

A self-updated copy never changes running work. It can only become a candidate, and a candidate becomes active only after it is qualified and a person activates it.

## Qualify a candidate

There are three ways, and all of them start the same requalification job. New work is paused while each model is checked, and running work is not stopped.

- Command line: `forgecommand agent-tool qualify` (run `forgecommand agent-tool status` first to see the candidate). It prints the job's ID, which `forgecommand agent-tool activate JOB_ID` then uses. Use `--sha256`, `--machine` and `--version` to name a tool exactly, for example one already on a worker machine. The qualification steps for an offline install are in [the agent tool section of the offline update guide](update-dependencies-offline.md#the-agent-tool).
- Admin: when the Fleet's models are all current and a candidate exists, the Fleet requalification card offers 'Qualify this copy'. See [the Admin page](admin-page.md).
- Setup: the wizard's `agent-tool` step offers the same command after activation. The default is no. See [the agent tool step](setup-wizard.md#the-agent-tool).

What each qualification run checks is in [Fleet qualification](fleet-qualification.md#the-agent-tool-and-what-the-terminal-may-set).

Look first at the tools in use and at the candidate, then start the job:

```bash
forgecommand agent-tool status
```

```bash
forgecommand agent-tool qualify
```

## A person activates

Passing qualification switches nothing. When every model passes, the job waits (up to two hours) for a person to press 'Activate' on the dashboard's Fleet requalification card, or to run `forgecommand agent-tool activate JOB_ID` at a terminal. Until then the active Fleet and its tool are unchanged. A failed, canceled, declined or interrupted job changes nothing.

## The hold limit

A requalification keeps new work paused only for a limited time. Each job records an absolute deadline when it starts: four hours by default, or a longer hold of up to 24 hours when the caller asks for one. A longer request is refused and nothing is paused. Nothing extends the deadline automatically. A person may raise it later, up to 24 hours from the start, but never lower it.

If the job is still active at the deadline (waiting, running, or passed and waiting for a person), it ends as failed, its results stay recorded as evidence, and new work is allowed again. A pause a person set meanwhile is left as they set it. A job that is already activating the Fleet is not cut short. Jobs recorded before this limit existed have no deadline.

## Roll back

If the newest activation is not working out, `forgecommand agent-tool rollback --plan` plans going back to the one before it. It uses the qualification records that activation was made with. It refuses, and says to requalify, if any of them no longer passes. The full path is in [the agent tool section of the offline update guide](update-dependencies-offline.md#the-agent-tool).

```bash
forgecommand agent-tool rollback --plan
```

## Nothing qualified means nothing runs

When an agent task would run on the controller machine and no qualified tool exists for it, dispatch refuses with `AGENT_TOOL_UNQUALIFIED`. This holds even when `require_qualified_dispatch` is off: the stored, qualified copy is the only thing ForgeCommand will launch, so there is nothing else to fall back to. The task stays ready. Qualify a tool, then dispatch again.

## Reasons you can see

Each reason is a stable code at the start of a message that says what happened and what to do.

| Reason | Where it appears | What it means | What to do |
|---|---|---|---|
| `AGENT_TOOL_UNQUALIFIED` | A refused dispatch (the task stays ready); the task's history and the worker's job result | No qualified agent tool is recorded for this model, so nothing was started. | Run `forgecommand qualification run` (or `agent-tool qualify`) and activate the result. |
| `AGENT_TOOL_UNRECORDED` | The reason a model is not qualified, in dispatch refusals and qualification checks | The model's qualification does not record which agent tool it ran with. | Requalify so the record names the tool. |
| `AGENT_TOOL_ADAPTER_MISMATCH` | The same places | The record names a tool for a different runtime than the one that would run the work. | Requalify with the runtime that will be used. |
| `AGENT_TOOL_COPY_MISSING` | Dispatch, `agent-tool qualify --sha256`, the qualification command | ForgeCommand holds no copy of the named tool. Nothing is downloaded. | Run `forgecommand qualification run` again so the configured tool is copied and qualified. |
| `AGENT_TOOL_COPY_INCOMPLETE` | Dispatch, `agent-tool status` (stored copy problem), qualification | The stored copy is missing a part. It is not used and is not repaired. | Move that directory aside, then run again to make a fresh copy. |
| `AGENT_TOOL_COPY_CHANGED` | The same places; also when a copy did not read back as written | The stored copy no longer matches its name, or the store, the copy's folder, its `COMPLETE.json` or the program is not owned by the service user or can be written by group or others. Such a copy is never run. | Find out who changed the store or its permissions, move the directory aside (or make the store private to the service user again), then run again. |
| `AGENT_TOOL_STORE_BUSY` | `agent-tool qualify`, the qualification command, the wizard | Another ForgeCommand process is writing the store. | Wait for it to finish, then run again. |
| `AGENT_TOOL_STORE_UNUSABLE` | The same places | The store folder cannot be used or written (disk, permission). | Fix the folder named in the message, then run again. |
| `AGENT_TOOL_SOURCE_NOT_FILE` | The same places | The configured source is not a regular file (for example a link or a folder). | Run `forgecommand setup wizard` again and change the answer that names the agent tool's full path (the wizard offers to keep or change each earlier answer). There is no separate setting command for it yet. |
| `AGENT_TOOL_UNREADABLE` | The same places | The tool file could not be read, so its identity could not be recorded. Nothing ran. | Make sure the file named in `config/controller.json` can be read by you. |
| `AGENT_TOOL_SOURCE_CHANGED` | The same places | The source changed while it was being copied, so the copy might not be the tool that was tested. | Let any update finish, then run again. |
| `AGENT_TOOL_CANDIDATE_INVALID` | `agent-tool qualify`, the qualification command | The tool named is not a full identity (adapter, version, 64-character sha256). | Name it by the sha256 `agent-tool status` shows, or leave it out to copy the configured tool. |
| `AGENT_TOOL_ALREADY_QUALIFIED` | `agent-tool qualify` with no options | The configured agent tool is the qualified one, and no model needs requalifying. Nothing was paused or changed. | Nothing to do. `forgecommand agent-tool status` shows the configured and the qualified tool. |
| `AGENT_TOOL_MACHINE_UNKNOWN` | Admin 'Qualify this copy', `agent-tool qualify --machine`, the API | No model in this requalification runs on the machine named. | Name one of the machines the message lists. |
| `AGENT_TOOL_PATH_UNSET` | The qualification command | The throwaway configuration for a check could not be pointed at the stored copy, so that case did not run. | Make sure the agent tool is named once in the controller's settings (run `forgecommand setup wizard` again to see and change it), then run again. |
| `AGENT_TOOL_CANDIDATE_UNAVAILABLE` | A worker job result | The worker's own agent program is not the one the controller qualified (its bytes differ), so the step was not run. | Install the qualified tool on that machine, or qualify the one it has (`agent-tool qualify --machine MACHINE_ID`). There is no command yet that upgrades the agent tool on a worker machine for you. |
| `AGENT_TOOL_STATUS_UNAVAILABLE` | `forgecommand agent-tool status` | The state could not be read, so nothing is claimed about it. | Check the controller database and the tool file, then run it again. |

`AGENT_TOOL_CANDIDATE` is not a refusal. It is the reason the Fleet card gives when every model is current and a candidate can be qualified. The same actions are available through the controller's API.
