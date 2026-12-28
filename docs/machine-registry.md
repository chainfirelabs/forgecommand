# Machine registry

ForgeCommand records which machine runs each piece of work. Every
installation has one built-in machine, `local`, and existing work is
attributed to it automatically. Work also goes to other machines: workers
enrolled with a one-time code (see [Add machines](guides/machines.md)),
machines the controller reaches over SSH, and Kubernetes clusters. A machine
you describe with a manifest here is checked for readiness, and it stays not
ready until a machine adapter is installed (see [Commands](#commands)).

## What stays on this machine

A machine an administrator marked managed gets a step's skill text when its
worker reports the skills feature. A Kubernetes cluster gets it once its image
has reported skills. A skill stays on this machine when it has approved
scripts, when the machine is not marked managed, when its worker does not
report skills yet, or when the machine is flagged after two skill mismatches in
a row. Callable tool connections stay on this machine in this release, and a
step that needs one waits for this machine. A managed machine whose worker
reports folders gets a read-only copy of a shared directory when the directory
allows remote use. On any other machine a step that needs a shared directory,
or a skill its machine cannot take, stops as BLOCKED before it starts, and
nothing is sent. Its card and
`forgecommand attention --details` say which skill or directory could not be
provided.

To get the work done, run the step on this machine, or stop giving it what it
needs: unassign the skill or the tool connection for the project, or ask the
project's owner to revoke the directory. Then retry the task. A step that may
use a skill already prefers this machine when a capability here can take it.

## Concepts

- **Machine manifest**: a versioned, digest-addressed description of one
  machine: its identifier, operating system, trust and network zones, egress
  policy, available runtime adapters, repositories, toolchains, compute, and
  concurrency limit. Credentials are referenced by profile name only;
  ForgeCommand never stores keys or secrets in a manifest.
- **Readiness**: evidence about whether a machine can accept work right now:
  reachability, runtime availability, repository access, credential
  readiness, policy restrictions, and capacity. Readiness is untrusted
  evidence with an expiry time. Missing, unknown, or expired evidence means
  the machine is not eligible.
- **Machine-scoped identity**: session, pane, and process identifiers are
  only meaningful on the machine that reported them. ForgeCommand records
  them together with the machine and never judges remote work by local
  process evidence.

## Commands

```bash
forgecommand machine validate --manifest machine.json
forgecommand machine import --manifest machine.json --actor NAME --reason TEXT
forgecommand machine reactivate --machine-id ID --manifest-digest DIGEST --actor NAME --reason TEXT
forgecommand machine list
forgecommand machine show --machine-id ID
forgecommand machine readiness --machine-id ID [--json]
```

`validate` checks a manifest without opening the controller database.
`list`, `show`, and `readiness` are read-only. `readiness` resolves the
installed machine adapter from `config/adapters.json` (written with
`forgecommand adapter allow --type machine`, see [adapters](adapters.md)) the same way the
controller does (it only checks that one is installed and never contacts the
machine), and prints one line per category with a `next:` line telling you
what to do, for example:

```text
not ready: no remote runtime adapter is installed
```

## Rolling back to an earlier manifest

Importing a manifest that was already imported changes nothing, because the
import ledger is append-only. To go back to an earlier version, run
`machine reactivate` with that version's digest (`machine show` lists every
imported version in `manifest_history`). The controller checks that the
version was imported for this machine and still validates, then records one
audited `MACHINE_MANIFEST_REACTIVATED` event; nothing is rewritten. The
roll-back lasts until you import a newer manifest, which always takes over.
Readiness observations belong to one manifest version, so a rolled-back
machine is not ready until it is observed again. If a roll-back record is
ever damaged, the machine is treated as unknown and receives no work.

## A model host's life

A machine that only serves a model (a model host) is enrolled with the role
`model-host`. It does not run an agent, so its self-test shows the agent's
sandbox checks as "not needed" instead of passing them. The controller accepts
that shape only from a machine that says it is a model host, and it never counts
it as a pass: approving such a machine as a work machine still needs the
sandbox checks to pass. The steps, in order:

1. **Enroll.** The worker presents a one-time code and is recorded as
   `QUARANTINED`. It is given no work.
2. **Key check.** The worker prints the last 16 digits of its own key
   fingerprint. An administrator types them at the controller's wizard; a
   mismatch grants nothing.
3. **Telemetry grant.** An administrator grants the machine telemetry for one
   model server (`forgecommand machine telemetry-grant`). A grant is not an
   approval, and the machine stays `QUARANTINED`. The grant reaches the worker
   only when the server's address has an explicit port and an output limit is
   set.
4. **Service report.** The worker finds the systemd service that runs the
   server, lists it in its own root-owned services list and reports it. The
   controller uses only a report received after the grant.
5. **Approve (optional).** Only a machine that will also do work is approved;
   a model host that only reports telemetry stays quarantined.

`forgecommand-worker setup` does the machine's side of steps 1, 2 and 4, and the
setup wizard does the controller's side of steps 1 to 4; see
[A model server on another machine](guides/install.md#a-model-server-on-another-machine) and
[Set up with the wizard](guides/setup-wizard.md#the-model-server). The worker's undo
command is `forgecommand-worker reset`; it does not remove the machine from the
registry, and an administrator ends the grant with `machine telemetry-revoke`
and the machine with `machine revoke`.

## What happens when a machine stops responding

Losing contact with a machine does not fail its work. The task moves to
`RECONCILE_PENDING`, its lease is suspended, and its capacity stays reserved.
ForgeCommand does not redispatch the task. When contact returns, the
controller asks the machine what happened:

- still running: the work continues;
- finished with evidence: the task waits for its result (remote result
  collection arrives in a later stage, and nothing is accepted
  automatically);
- proven stopped: the normal retry policy decides what happens next;
- unknown: the task keeps waiting.

You can always cancel a task that is waiting for reconciliation.
