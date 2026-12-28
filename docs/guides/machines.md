# Add machines and look after certificates

Use this page to let another machine do work for your ForgeCommand controller, and to look after the certificates that make that safe. It covers enrolling a machine with a one-time code, approving it, listing your machines, renewing a certificate and revoking a machine. Run the commands on the controller's machine as the person who runs the controller, unless a step says it runs on the other machine. The names `example-machine` and `worker.example.test` are examples; use your own.

## Before you start

For a model server on another machine, the setup wizard does these steps for you and tells you when to go to the other machine: see [A model server on another machine](install.md#a-model-server-on-another-machine). A controller in a container or on Kubernetes holds no machine enrollment when it is new; enrolling needs the controller's worker listener, which those installs do not turn on.

A machine connects out to the controller, so the controller must be listening for machines. Nothing listens by default. The wizard turns the listener on when you add a model server on another machine. To turn it on yourself, give the address of the machine that will connect (a number such as `192.0.2.20`, not a name). First read the plan. It shows the service change and prints a digest, and it changes nothing. It works only on the service that the setup wizard wrote; without it, the command refuses and tells you to run the wizard:

```bash not-tested=changes-services
forgecommand setup worker-listener --model-host "<server-ip>" --plan
```

Then apply exactly what you read, with the digest it printed. This restarts the controller's service:

```bash not-tested=changes-services
forgecommand setup worker-listener --model-host "<server-ip>" --confirm "<digest>"
```

The listener's address is the one the plan shows, for example `192.0.2.5:9443`. Give that address to the machine you enroll.

## Make a one-time code

Only an administrator can make or revoke a code. A machine joins with a code that works once and is valid for one hour. The command prints the code once and the exact command to run on the machine. Nothing keeps the code in a readable form, so copy it now. The ID is how the machine is named from then on: lowercase letters, digits and dashes. Replace `example-machine` with your own.

```bash
forgecommand machine code create --machine-id example-machine
```

Add `--ttl 30m` for a shorter time. To see which codes are used, unused, expired or revoked (the secrets are never shown), or to stop an unused one:

```bash
forgecommand machine code list
```

While the controller is running, the command also prints the enrollment command with the controller's real listener address (one command for each address when it has several: use the one the machine reaches the controller by). If the listener is off, it refuses and changes nothing; if the controller is not running, it prints a placeholder address to replace, and the Admin page shows the real one.

A code names one machine ID. If a machine of that ID is already enrolled, the command refuses and says to choose another ID, such as `example-machine-2`.

## Enroll the machine

On the other machine, as an ordinary account, install the worker and start its setup. Setup asks for the controller's address and for the code, with the typing hidden. [A model server on another machine](install.md#a-model-server-on-another-machine) has the install command.

Setup first asks what the machine is for. Choose 2, "This machine will also run ForgeCommand's agents", for a machine that runs agents. After it enrolls the machine, setup asks for the full path of the agent program (it must be an installed file that reports its version), then for the model server the agents use: its address as `HOST:PORT`, the served model id, the model identity and a name, and the context size and the output limit. It checks that the server answers and lists the model before it writes anything. It then writes the worker's user service, asks for your yes, and starts it. Only when the worker is running does it print the `forgecommand machine approve` command to run on the controller, so you do not start the worker yourself. If setup stops, run the resume command it printed (`forgecommand-worker setup --resume`): it carries on from the step where it stopped.

If the worker is already installed there, enroll it directly. Give `-` as the code, so the code is read from what you type and never appears in the process list. Type or paste the code and press Enter:

```bash not-tested=needs-remote-machine
forgecommand-worker enroll --controller worker.example.test:9443 --code -
```

The command checks the controller's certificate against a fingerprint that the code carries, so a different machine that answers on that address is refused. If the controller's certificate carries a different name than the address you typed, add `--server-name` with that name. The machine is now enrolled but not trusted: the controller can see it and gives it no work.

## Approve the machine

List the machines that are waiting for approval, with what each reported about itself:

```bash
forgecommand machine pending
```

Approve one by saying what it may do: its trust zone, the repository it may work on, and how many steps it may run at once. An operator can approve or refuse a machine, but needs the approve level on every repository named, or an administrator. Only an administrator can choose `managed`, which also lets the machine receive a request's documents and the text of a step's skills. A worker also reports the remote features its build supports (`skills`, `folders`, `tools`), which ForgeCommand reads as a compatibility check only: a machine gets a feature only when its approval and consent allow it, and an older worker must be updated first. Upgrade the controller before its workers, because a worker that reports features needs a controller at the same release or later. Use the ID of a repository you registered. The reason and your name go into the history:

```bash not-tested=needs-remote-machine
forgecommand machine approve --machine-id "<machine-id>" --trust-zone restricted --repository "<project-id>" --concurrency 1 --actor "<your-name>" --reason "<reason>"
```

Approving does not finish the job. The controller sends the machine one small test task and checks the answer itself, and only then gives it work. To turn a waiting machine away, use `forgecommand machine refuse` with the same `--machine-id`, `--actor` and `--reason`; its certificate stops working at once.

## What stays on this machine

A machine you marked `managed` gets a step's skill text when its worker reports the `skills` feature. A Kubernetes cluster gets it once its image has reported skills. A skill stays on this machine in four cases: it has approved scripts, the machine is not marked managed, the machine's worker does not report skills (update the worker to a build that reports skills), or the machine is flagged after two skill mismatches in a row ([clear the flag](#clear-a-machines-skills-flag)). A step with a skill that would run on a machine that cannot take it stops as BLOCKED before it starts, and nothing is sent. Its card and `forgecommand attention --details` say which skill could not be provided and on which machine.

Callable tool connections stay on this machine in this release. A step that needs one waits for this machine and is never sent to another. A managed machine whose worker reports folders gets a read-only copy of a shared directory when the directory allows remote use. Any other machine gets no copy, and neither does a machine flagged after two folder copies in a row did not match their manifest ([clear the flag](#clear-a-machines-folders-flag)). A step that needs a shared directory then waits for the controller machine, and stops as BLOCKED before it starts if the controller machine cannot take it. The line on each machine's card on the Admin page says which of this applies to that machine (its skills, its tool connections and its shared folders); an older controller shows the same general words for every machine.

To get the work done, choose one, then retry the task from its card:

- Run the step on this machine. A step that may use a skill already prefers this machine when a capability here can take it.
- For a skill, mark the machine managed, update its worker, or clear its flag, as the card says.
- Stop giving the step what it needs. Unassign the skill or the tool connection for the project (see [Skills and Tools](skills.md#skills-and-tools)), or ask the project's owner to revoke the directory.

## Environment steps on a machine

A step of an environment can run on a machine you added, for example `machine-b`, when the machine is approved, ready and allowed to work on that repository. The controller sends the step's packet and the files it needs. If the machine is not `managed`, the plan's description stays on the controller and the step gets a short note instead.

The environment, the check catalog, the review, the approval and the record stay on this controller. When the machine finishes, the controller fetches the result and judges it here.

When the machine is lost while it runs a step, the step stops for a person. The words name the machine and the part, for example: "The machine machine-b stopped answering while it ran part a-api. ForgeCommand has not restarted it. Check the machine, then choose what to do." ForgeCommand never restarts the step or moves it to another machine on its own. You decide. See [Environments](environments.md) for the page.

## Kubernetes clusters

A Kubernetes cluster is one machine that runs each step's agent as a pod. It is off until an administrator adds a cluster, and only at the workstation. The Admin page's Machines card has a Kubernetes clusters list that shows where each cluster stands, but it does not add or change one.

An administrator adds a cluster, gives it a new configuration version or changes its model endpoints with `forgecommand cluster add --cluster-id example-cluster`, `forgecommand cluster change` and `forgecommand cluster endpoint add` or `endpoint remove`. Each command asks for the settings, shows a plan, and applies it only when you repeat it with `--confirm` and the plan's digest. `--config cluster.json` supplies the settings for an automation. `forgecommand cluster show` lists the clusters, and `forgecommand cluster show --cluster-id example-cluster` shows one. Anyone who can read the controller's state can run `forgecommand cluster rbac --print` and `forgecommand cluster policy --print` to see the Role and the network policy the cluster's operator applies.

Each model endpoint of a cluster is reached one of two ways. With `--certificate FILE`, the endpoint is `https://ADDRESS:PORT`, and the server's one PEM certificate is pinned: the pods verify it before they send any request byte. The system trust store is never used. Without a certificate, give `--plain-http-statement "TEXT"`, your written acceptance that the traffic is unencrypted and the server is not authenticated. Each `endpoint add` and `endpoint remove` prints the change and a digest and stores nothing (exit code 4) until you repeat it with `--confirm "<digest>"`. The new configuration version has to pass `forgecommand cluster check` and its test job before the cluster gets work. The configuration's `insecure_network` key is the only switch for plain HTTP, and the endpoint commands keep it in step: it is `true` exactly when one endpoint is plain HTTP. `forgecommand doctor` shows `inference.cluster_network` as DEGRADED for each cluster with a plain endpoint and names it. To fix that, remove the plain endpoint and add it again with `--certificate`.

A cluster is approved with the same machine decisions as a worker, for example `forgecommand machine approve --machine-id example-cluster --trust-zone restricted`. The cluster's newest configuration version must have passed its check first, and the approval records that version and the cluster's isolation. An administrator or an operator can approve a cluster as `restricted`; only an administrator can approve it as `managed`. A cluster whose pods cannot have a user namespace is a lower trust level: only an administrator can approve it, only as `untrusted`, and the preview says "LOWER TRUST: this cluster cannot give a pod its own user namespace" before anything is recorded. Only a `managed` machine or cluster receives a request's documents, so an `untrusted` cluster never does. An administrator revokes a cluster with `forgecommand machine revoke` or declares its work lost with `forgecommand machine abandon`.

A step that ran in a cluster shows the cluster, its isolation and, for a lower trust level, "lower trust: no user namespace" where you decide on its result. The live activity of that step shows the pod's state, its events and the end of its log as text, marked as coming from the cluster. ForgeCommand does not act on those words.

## List your machines

```bash
forgecommand machine list
```

It lists this machine and every machine that was imported or enrolled. To see one machine's details and whether it can take work, ask for it by ID:

```bash not-tested=needs-remote-machine
forgecommand machine show --machine-id "<machine-id>"
```

`forgecommand machine readiness --machine-id "<machine-id>"` says why a machine does or does not accept work.

## Look at the certificates

The controller holds a small set of certificates. The first column of the list is the id. Each row shows its expiry, the days left and a state: OK, RENEW SOON, EXPIRED or UNREADABLE. A certificate is RENEW SOON when less than a third of its whole life is left. The list changes nothing and ends with the command for anything that needs attention:

```bash
forgecommand certificates list
```

[Certificates](../operations/certificates.md) says what each one is, what stops working when it ends, and how to replace a certificate that pins a model server.

## Renew a certificate

Only the listener's certificate and a model host's client certificate (`inference-client:<machine id>`) are renewed from here. A certificate is made the first time it is needed, so `listener` can be renewed only after the controller has listened for a machine; before that, the command says there is nothing to renew. A renewal is a plan first. The plan changes nothing and prints a digest. Its exit status is 4, which means a confirmation is needed:

```bash not-tested=needs-remote-machine
forgecommand certificates renew listener --plan
```

Confirm with the digest the plan printed. The digest covers the certificate as it is now, so if it changed since you made the plan, the confirmation is refused and you plan again. Your name goes into the history:

```bash not-tested=needs-remote-machine
forgecommand certificates renew listener --confirm "<digest>" --actor "<your-name>"
```

A running controller loads a renewed listener certificate within 6 hours; restart the controller to load it at once. Then run `forgecommand certificates list` again and check the new expiry. A model host's client certificate is staged first and switches when the model host confirms it, usually within a minute; the list shows "renewal staged" until then.

## Revoke a machine

Revoking takes a machine's access away at once. Its running steps are asked to stop and its next request is refused. Only an administrator can do it. Say who you are and why; both go into the history:

```bash not-tested=needs-remote-machine
forgecommand machine revoke --machine-id "<machine-id>" --actor "<your-name>" --reason "<reason>"
```

Revoking does not remove anything on the other machine. To remove the worker there, see [Remove ForgeCommand](install.md#remove-forgecommand). If you think a model host's key has leaked, renewing its certificate is not enough; [Certificates](../operations/certificates.md#renewing-an-inference-client-staged-then-active) lists the steps.

## When a machine goes silent

A step on a machine that the controller has not heard from for ten minutes is marked stalled, and the controller releases its claim on the step. The setting `remote.silent_machine` decides what happens next. With `retry`, the default, the step is tried again at once on another machine that can run it, within the step's attempt limit. With `offer`, the controller asks a person first. To change it, run `forgecommand settings set remote.silent_machine offer`, or `retry` to go back.

Partial work that comes back from the machine later is kept as evidence and never applied. A step that is part of an environment is the exception to `retry`: it always stops for a person.

## Forget a machine's project copies

A worker machine keeps a copy of each project it has worked on, so the next job on that project ships only what changed. That copy is source code at rest on the machine, like a finished job's folder. To make a machine delete it, ask it to forget. Forgetting only removes copies, so it needs no step-up and no reason; it is recorded in the history with who asked.

```bash not-tested=needs-remote-machine
forgecommand machines forget-projects "<machine-id>" --repository "<repository-id>"
forgecommand machines forget-projects "<machine-id>" --all
```

`--repository` can be given more than once. The controller stops using the named copies at once: the next job for that project on that machine ships the whole project again. The machine deletes the copies at its next report and says which it deleted and which remain; the machine's card on the Admin page shows the last reported list and the state of the request. The same request is the button `Forget project copies on this machine` on that card. It is also sent for you when a machine's access to a repository is removed. A request the machine has not answered within a day is shown as unanswered; ask again once the machine reports. Run it for a machine you no longer trust before you revoke it: a revoked machine cannot be told to delete anything.

One setting in the Admin page card `Project copies on machines` (or `forgecommand settings set`) controls this: `workers.project_cache_cap_bytes` is how much project copy each machine may keep (default 10 GiB, `0` turns copies off, at most 1 TiB). One value applies to every machine. The controller sends a whole project in one piece only up to 512 MiB, and refuses a larger one with a message that says so; that limit is fixed.

## Clear a machine's skills flag

When two steps in a row stop on a machine because it could not place the skills it was sent, the controller sets a flag on that machine and sends it no skills until an administrator clears the flag. Fix the cause on the machine first, then run `forgecommand machines clear-skills-flag "<machine-id>" --reason "<why>"`. The reason is required (up to 300 characters) and is recorded in the history with who cleared the flag. A machine with no flag is refused. After the clear, steps that need skills can go to the machine again; if it still cannot place them, two more mismatches in a row set the flag again.

## Clear a machine's folders flag

Each copy of a shared folder is checked against its manifest when the machine places it. When a copy does not match, the step stops, the controller drops the job's staged inputs, and the retry stages the copy again. When two steps in a row stop this way on one machine, the controller sets a flag on it and sends it no folder copies until an administrator clears the flag. A step that needs a shared folder then waits for the controller machine. A failed write, a missing copies folder or a full disk does not count toward the flag. Fix the cause on the machine first, then run `forgecommand machines clear-folders-flag "<machine-id>" --reason "<why>"`, or use `Clear folders flag` on the machine's card on the Admin page. The reason is required (up to 300 characters) and is recorded in the history with who cleared the flag. A machine with no flag is refused. After the clear, steps that use shared folders can go to the machine again; if its copies still do not match, two more mismatches in a row set the flag again.

## Keep a model host's telemetry grant running

A model server on another machine is read through a telemetry grant: after you have checked that machine's key, an administrator lets the controller read its operating-system telemetry for one model server. The setup wizard makes this grant for you and asks for the longest it can, one year. The grant is not an approval. The machine stays in quarantine, gets no work, and the controller reads nothing from it once the grant ends.

Status warns a week before a grant ends, and also if one is still open after its end date. The warning names the machine, the model server, the date and the commands to run. When a grant ends, the controller stops reading that machine's telemetry and the machine closes its secure front for that model server. The controller can use the secure front for a model server once you run `forgecommand setup endpoint tls "<endpoint-id>" --machine "<machine-id>" --plan` and then confirm it ([Use a model host's secure front](administer-from-the-cli.md#use-a-model-hosts-secure-front-and-set-its-client-certificate)). The first time, add `--front` with the literal address and port the model host's front listens on, for example `--front 10.42.0.10:8443`, to the plan and the confirm: the controller can only sign the front certificate after the server is set to that address. Until you do, it reaches a model server on another machine by pinned https or plain http, the way the setup wizard or `forgecommand setup endpoint add` set it up, and a grant ending does not stop that connection. Once a server uses the front, the controller uses the front only while the grant is open: when the grant ends or runs out, the controller stops using the front for that model server and refuses to send it anything, so renew the grant before it ends.

The secure front also closes by itself when the controller stops accepting its machine. If the controller refuses the machine's identity (for example after `forgecommand machine revoke`), the front closes at once. If the controller does not accept a report for 5 minutes, the front closes and accepts no connections, because the controller is its only client; a refusal that does not name the machine's identity (for example from a proxy in between) counts toward those 5 minutes instead of closing the front at once. A separate timer on the machine enforces the 5 minutes, so a machine whose report is stuck still closes it. The machine says so in its log. The front reopens by itself once the controller accepts the machine again and its grant is open.

To renew a grant, run `forgecommand machine telemetry-revoke --machine-id "<machine-id>" --actor "<your-name>" --reason "<reason>"` and then `forgecommand machine telemetry-grant --machine-id "<machine-id>" --endpoint "<endpoint>" --expires-days 365 --actor "<your-name>" --reason "<reason>"` at an interactive terminal as an administrator. The machine's secure front pauses for a few minutes, until the machine fetches its new front certificate by itself. A grant that has already ended needs only the second command. A machine that has ever held a grant is never refused just because it waited for approval: it stays in quarantine and keeps renewing its certificate until an administrator approves, refuses or revokes it. A machine that was never given a grant is still refused after 30 days of waiting.

## Upgrade a worker

Use this to move an enrolled worker to a newer release without enrolling it again. It works for a worker that `forgecommand-worker setup` started as a user service on that machine. Run these steps on the worker's machine, as the ordinary account that runs the worker, after you have upgraded the controller.

1. Install the new release. The installer sees that the worker is already enrolled and starts the upgrade instead of a new setup. It shows the plan: the service file, the worker program it runs now, the worker program it will run, and a digest. It changes nothing until you answer `y`:

```bash not-tested=changes-services
./install.sh --worker
```

2. Read the plan, then answer `y` to switch. The service file is rewritten, the user service is restarted and checked. If the new release does not start, the old service file is put back and the old release runs again; the old release folder is never removed.

3. To do the same without a prompt, run the command from the new release's folder (`~/.local/share/forgecommand-worker/<release>/venv/bin/forgecommand-worker`), read the plan first, then give its digest:

```bash not-tested=changes-services
forgecommand-worker upgrade
forgecommand-worker upgrade --confirm "<digest>"
```

4. Check the worker from the same release:

```bash not-tested=needs-remote-machine
forgecommand-worker status
```

The upgrade refuses, changing nothing, when this folder holds no enrollment, when setup did not finish starting a user service, or when the service file is not exactly what setup wrote (it may have been changed on purpose, so upgrade leaves it alone; point its program path at the new release yourself, then run `systemctl --user daemon-reload` and `systemctl --user restart` for it). A worker on a machine the controller reaches over SSH has no service: print the line again on the controller with `forgecommand ssh-machine authorized-key --print --worker-program PATH ...`, where PATH is the new release's full `forgecommand-worker` path (the upgrade, `forgecommand-worker status` and the install print it), and replace the old line in that machine's `authorized_keys` with it.

## If something goes wrong

- The machine says the code is not valid. It may be mistyped, already used, revoked or past its hour. Make a new code with `forgecommand machine code create`.
- The machine says the controller cannot be reached. Check the controller's address and that the listener is on (see "Before you start"), then run the same command again. The code is still unused unless the controller said otherwise.
- The machine says it is for a different ID than you gave. A code decides the ID. Make a code for the ID you meant.
- A machine shows as waiting for approval for a long time. Nothing runs on it until you approve it. Run `forgecommand machine pending`.
- A step stopped as BLOCKED because a skill or a shared directory could not be provided on another machine. See [What stays on this machine](#what-stays-on-this-machine).
- A certificate shows as RENEW SOON or EXPIRED. Renew the listener or the client certificate as above. If the machine authority itself has expired, check the controller's clock first; a wrong clock looks the same.
