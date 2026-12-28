# Administer ForgeCommand from the command line

Use this page to look after a ForgeCommand controller from the machine it runs on: check that it is healthy, give people accounts, issue access to their devices, review the controller's settings, look into one task, find out why no model server can take a task, keep backups, restore one and stop the controller at once.

## Before you start

Run these commands as the person who runs the controller, on the controller's machine. They talk to the controller's own files, so they work without signing in through a browser and they cannot be used from another machine.

A change to an account, to what a token may do, or to the settings shows you what will change and asks you to type y or n. Revoking a token does not ask. Add `--yes` to skip the question in a script; what will change is still printed. Without `--yes` and without a terminal, nothing changes.

A command that changes the controller records the operating-system account that owns the controller's state folder, as `local-uid-<uid>` (for example `local-uid-1000`). It checks first that you are that account, and it never reads your name from `USER` or `LOGNAME`. `--actor` is only a label: most commands keep the name you type in a separate audit entry, and `setup apply` and `benchmark` print it as a note. If its group or every user can write to the state folder, the command refuses and tells you to run `chmod go-w` on it. Older history keeps the names it was written with, such as `local-operator`.

Names in this page are examples: Alex and Sam for people, `reader-phone` for a device and `forge.example.test` for the address of your dashboard. Use your own.

## Read a command's result

Every command ends with one of these exit codes:

| Code | Meaning |
| --- | --- |
| 0 | The command did what was asked. |
| 1 | The command was refused or the check failed. Nothing was changed. |
| 2 | The command line was wrong. |
| 3 | An unexpected internal error. It says nothing about your request. |
| 4 | A plan was shown and nothing was changed. Run the command again with the confirmation it names, `--confirm DIGEST` or `--yes`. |
| 78 | The container's start-up check refused the state or configuration folder, for example because of an unsupported file system, so nothing started. The message says which. |

`doctor` uses the same table: a healthy machine is 0, a degraded or blocked one is 1 (its `status` field says which), and an internal error in a check is 3. A refusal prints one JSON error object, such as `{"schema_version": "1.0", "error": {"code": "CONTROLLER_BUSY", "message": "..."}}`. The message says what failed, why it matters and what to do next.

By default an answer is written in words. Every value has a label, times use the system's time zone on a 12-hour clock with the zone's abbreviation, yes and no replace true and false, and a long digest is cut to 12 characters. When something needs you, the answer ends with a "What to do next:" list that gives each action as an exact command. When nothing does, commands such as `status`, `doctor`, `attention` and `task list` say "Nothing needs your attention."

For a script, add `--json` before or after the command, or set `FORGECOMMAND_OUTPUT=json`. The exit codes stay the same. A command whose output you feed to another command (`fleet draft`, `setup inspect`, `setup plan`, `objective planning-bundle` and `objective review-bundle`, among them) prints JSON when its output goes to a file or a pipe, and words only at a terminal.

Every command also writes its full result as one JSON line to `.runtime/logs/cli/cli-YYYYMMDD.jsonl` under the controller root. The folders are owner-only (0700), the files are 0600 and secrets are redacted. A file that would pass 10 MiB rolls over to a new one, and files older than 14 days are removed. The last line of a plain answer names the log file. If the log cannot be written, the command still ends as it would have, and the answer says "(Result not logged: ...)".

Commands that only read open the database read-only and never create, upgrade or write it. A command that runs controller logic takes the controller lock, so it is refused with `CONTROLLER_BUSY` while `serve` holds it. Opening a database that must be created or upgraded takes the lock too, and is refused with nothing changed if another process holds it. A database that is already current is only verified, so reads never wait on `serve`.

## Check the machine

`forgecommand doctor` runs read-only checks on the configuration, the database, the folders the controller writes to and the programs it needs. It changes nothing. It ends with a non-zero status when a check is blocked, so a script can notice, and each problem comes with the next step to take:

```bash
forgecommand doctor
```

For a program to read, add `--json`:

```bash
forgecommand doctor --json
```

Before the first install, `forgecommand doctor --prerequisites` checks only that the machine is ready; see [Install ForgeCommand](install.md).

`forgecommand health` prints one line and ends with status 0 when the controller's database is readable and passes its integrity check, or 1 when it is not. It is what a container's health check uses:

```bash
forgecommand health
```

For a container or Kubernetes probe, use `forgecommand health --probe`, and add `--require-controller` when the probe should fail unless the controller is running.

`doctor` includes these checks:

- `sandbox.controller_checks` says how required checks run and whether one can. `in-process-sandbox` means the bubblewrap sandbox, with `prlimit` limits, starts on this machine. `job-fallback` means it cannot, but the chart's Kubernetes Job fallback is set up and the controller's service account has every permission it needs, so each check runs as an isolated Job. `unavailable` is DEGRADED: neither works, for example in a default container or on a host that restricts unprivileged user namespaces. ForgeCommand then refuses to verify changed work rather than run checks without isolation, and the task stops as BLOCKED with "Checks could not run: the check sandbox is unavailable on this controller". Fix the sandbox the check names (allow user namespaces on the host, start Compose with `compose.check-sandbox.yaml`, or set `verification.jobFallback.enabled=true` in the Helm values), then choose Retry on the task.
- `sandbox.worker_network` runs a short real probe. A throwaway sandbox with the production network settings must reach a local test listener only through the inference relay, and must not reach a second loopback port. It is DEGRADED when workers share the host network (`omp_execution.network` is `host`), when the sandbox or relay is missing, or when the boundary cannot be verified.
- `scope.semantics` lists unfinished tasks whose write scope no longer reaches tracked files it used to reach. Write scopes match whole path segments, so an older scope such as `src/*` now covers only the files directly in `src`. Rewrite such a scope as `src/**`.

A process verifies the whole database, including every append-only ledger, the first time it opens it, and again for `doctor`, which also runs the SQLite integrity check. After that, each open recomputes a schema fingerprint and replays only the ledger rows added since, so a dropped trigger, a weakened constraint, a swapped file or a changed ledger row is still refused. A long-running process repeats the full verification every 10 minutes.

To send a problem to support, write a diagnostic bundle to a file that does not exist yet, with `forgecommand diagnose bundle --out diagnostics.tar`. The bundle is an owner-only archive of at most 5 MB. It holds versions, `doctor` and status output, the names and digests of configuration keys, upgrade and backup history, and recent audit events as metadata. It never holds prompts, worker transcripts, task packets, diffs, tokens or credential values, so it is safe to attach to a support request.

## Standby, and what to check before work

A controller that is paused and drained is in a safe standby, not a failed service. `status` lists it under Standby with the commands that start work again. `doctor` may report DEGRADED for it, because its switches check reports that dispatch is intentionally restricted. Read the other checks: if they are healthy, DEGRADED here only describes the standby.

Before you submit work, make sure a Fleet is active. `forgecommand status` prints `Active Fleet: none` on a controller that has none, and a new installation starts that way. Qualify and activate a Fleet first, as [Fleet qualification](fleet-qualification.md) describes. A model server that answers `/v1/models` is not by that fact ready to take work.

The running controller re-checks capabilities and model server health every minute, so this command shows current results:

```bash
forgecommand capabilities
```

`forgecommand capabilities --refresh` checks by hand. It runs only while the controller is stopped, and beside a running controller it is refused and changes nothing. To look at the model servers without sending a prompt, list them. The list contacts nothing; use each address it shows to check that server yourself. An optional server that is offline is normal:

```bash
forgecommand setup endpoint list
```

On the controller's read-only loopback address, `/` and `/dashboard` both open the Status page.

## See what needs your attention

`forgecommand attention` lists everything that waits on a person: approvals, failed runtimes to acknowledge, a publication to confirm, an emergency stop to clear and other blockers. At a terminal it walks through the items one at a time. Without a terminal, or with `--json`, it only prints the list, each item with the exact command that handles it:

```bash
forgecommand attention --list
```

In the walk-through you type a letter and press Enter. The prompt shows the letters that fit the item in front of you, for example `a` to approve, `r` to reject with direction, `c` to cancel the task, `t` to retry, `k` to acknowledge a failed runtime, `x` to clear the emergency stop and `p` to publish after you have run the git commands it shows. `d` pages the full diff on an approval and decides nothing. `s` skips the item and `q` quits. A letter the prompt does not list is asked for again, and after five tries the walk-through quits. Reaching the end of the input quits too, so skipping, quitting and a closed input never decide anything.

Desktop notifications are a hint on top of this list. They need a desktop session and `notify-send`. If none appear, run `command -v notify-send`, check that `DISPLAY`, `WAYLAND_DISPLAY` or `DBUS_SESSION_BUS_ADDRESS` appears in `systemctl --user show-environment`, and read the service journal. A missing notification changes no task state, so use the dashboard or this command instead.

## Finish a session, and recover after a failure

To stop for the day, run `forgecommand attention` and deal with what you want to deal with. Then run `forgecommand workers drain`, `forgecommand pause` and `forgecommand status`. Draining stops new workers and pausing stops new scheduling. Evidence and partial work stay where they are.

After failed work or a controller restart, pause and drain first, then run `forgecommand recover`, which reconciles saved results and leases. Look at `forgecommand blockers` and `forgecommand task list` afterward. Do not delete a worktree, a branch, a result packet or a database file while it is unclear who owns it.

## Clear finished requests

A finished request can be hidden from Your requests, and a hidden one can be brought back. Nothing is deleted. A request that is still in progress must be canceled first. The commands are `forgecommand requests clear REQUEST_ID`, `forgecommand requests clear-finished` for every finished request at once, and `forgecommand requests restore REQUEST_ID`. The controller removes finished requests for good after 90 days.

## Create accounts for people

An account is a person. Give each person their own so that everyone sees their own work and an administrator sees everyone's. An `operator` submits and reviews work; an `admin` also manages everyone's work and the accounts. The first account you create turns person-based access on: a device that belongs to no account then sees only what it asked for itself, so attach your own devices afterward (see the devices section).

```bash
forgecommand account create Alex --role admin --yes
```

```bash
forgecommand account create Sam --role operator --yes
```

List the accounts, their devices and the devices that belong to nobody yet:

```bash
forgecommand account list
```

Change a role, rename an account, or turn one off. Disabling refuses the account's devices until you enable it again; nothing is deleted:

```bash
forgecommand account set-role Sam --role admin --yes
```

```bash
forgecommand account rename Sam --to Samuel --yes
```

```bash
forgecommand account disable Samuel --yes
```

```bash
forgecommand account enable Samuel --yes
```

A project belongs to an owner. For a new project that is the account that made its first request. For an existing project an administrator names the owner with `forgecommand share owner --project demo --to Sam`, where the project is a registered repository id from `forgecommand repo list`. The owner sees all of the project's work and can share it, and an administrator can share any project. `forgecommand share grant`, `share revoke` and `share list` give and take away access. `forgecommand share grant --project demo --to Sam --level edit` gives Sam the second of the four levels, above read and below review. The fourth is approve. Like the account commands, each change is shown and asked y/N, and `--yes` skips the question.

## Let a person choose their password

You never set or see anyone's password. Issue a one-time setup code instead. It is shown once, works once and is valid for 24 hours. The person opens the sign-in page, chooses "Set up with a code", enters the code and picks their own password. Hand the code over privately. By default the command also prints a QR code that holds a sign-in link; add `--no-qr` to leave it out, or `--origin https://forge.example.test` to name the dashboard's address the link should use:

```bash
forgecommand account setup-code Alex --no-qr --yes
```

If a person forgets their password or loses their phone, reset it. The old password stops working now, every sign-in of the account ends and a new setup code is shown once. Add `--clear-authenticator` when they also lost their authenticator:

```bash
forgecommand account reset-password Alex --no-qr --yes
```

See a person's password sign-ins (the device, the address and when; never a password), and end them all if you are worried. Passwords and access tokens are not touched:

```bash
forgecommand account sessions Alex
```

```bash
forgecommand account end-sessions Alex --yes
```

## Issue access to a device

A device, such as a phone or a script, signs in with an access token. `--kind human` is for a person's device, `automation` for a service. Pick what it may do with `--preset`: `dashboard-read` only looks, `dashboard-actions` also lets a person approve, reject, retry, cancel and ask for work (human devices only), and `hub-read` gives a service on your network the counts-only activity summary (automation only). `--expires-in` is required, for example `12h` or `30d`, and may be anything from 60 seconds to 366 days. A preset only picks scopes, so it never widens what a decision allows: approving changed work, clearing the emergency stop and describing work stay with a person. Add `--scope` to a preset to widen it. A token needs a preset or at least one scope. A person's token cannot hold `hub:read` or `job:submit`, and an automation token cannot use `dashboard-actions`. Add `--no-qr` to leave out the QR code:

```bash
forgecommand token issue --principal reader-phone --kind human --preset dashboard-read --expires-in 30d --no-qr
```

The token is printed once. ForgeCommand keeps only a hash of it and cannot show it again, so store it in a password manager now. The Token ID it prints is what you use to revoke it. List every token without its secret:

```bash
forgecommand token list
```

Make a device belong to a person. Its past requests become that person's. Use the device's name as `token list` shows it, or its 16-character token id:

```bash
forgecommand account attach reader-phone --account Alex --yes
```

Detach it again, and it sees only what it asked for itself:

```bash
forgecommand account detach reader-phone --yes
```

Add one scope to a person's device without issuing a new token. The device uses it the next time it sends a request. The before and after scopes are printed and the change is recorded. Without `--yes` the command asks y/N at a terminal and refuses when no terminal is attached:

```bash
forgecommand token grant "<token-id>" --scope fleet:requalify --yes
```

`token grant` runs only on the workstation. It asks for your yes at a terminal after showing the device's name, expiry and the scopes before and after, and `--yes` skips that. It refuses an unknown scope, an unknown, revoked or expired token, a scope only automation may hold, and a token that belongs to an automation principal. The grant is recorded in a ledger that cannot be changed, so revoke the token to end all of its access.

`forgecommand status`, `forgecommand attention` and the Status page warn before an active token expires: 7 days ahead, or in the last quarter of its lifetime when that is shorter, so a 3-hour token warns in its last 45 minutes. The warning shows the `token issue` command for the soonest one, with the same principal, kind and scopes, and clears once the same principal holds a longer-lived token with the same scopes. It never shows a token or its id. When the sign-in listener is on, no active token can read, and no account with a password or setup code and no identity provider exists, the item asks for action instead.

To renew a device's token, run the same `token issue` command again with the same principal, copy the new token into the Access token box on that device and check that the dashboard loads. Issuing a new token does not end the old one, so the device never has a gap. When the new one works, run `forgecommand token list` to find the old token's id and revoke it. `token list` shows each token's id, principal, scopes, expiry and status, and never the token itself. To add another device, issue a token with a new principal name.

Revoke a token when a device is lost. A revoked token stops working at once and this cannot be undone:

```bash
forgecommand token revoke "<token-id>" --reason "phone lost"
```

## Look at the settings

Show the controller's stored settings, their version and which repositories may use a cloud connection. Turning cloud on and off has its own page: [Turn cloud access on and off](cloud-access.md).

```bash
forgecommand settings show
```

Every change is a numbered version with who made it and why. List the latest ten, or choose how many with `--limit`:

```bash
forgecommand settings history
```

Write the current settings to a file as JSON. The file must not exist yet, and no secret is ever written to it:

```bash
forgecommand settings export settings.json
```

Read a file written by `settings export`. It shows the differences and asks y or n. It is refused when the file is based on an outdated version, so you cannot overwrite a newer change by accident:

```bash
forgecommand settings import settings.json --yes
```

## Look into one task

`forgecommand task list` lists the tasks with their ids. `forgecommand task show` prints one of them as short lines: its state, project and step, who holds it, what failed, the next step, the files it may write and where its files are. A task held because a plan template confirmed a high-risk plan reads "Held by a plan template" and says an administrator releases the plan. Put the task's id in place of `<task-id>`:

```bash
forgecommand task show "<task-id>"
```

With `--json`, the answer also has a `detail` object: the task's state, step, current attempt, holds, last problem, next step, the files it may write and the file locations the controller recorded. The plain output shows the same facts, only the ones recorded, and not the full lists the `detail` object holds. The command reads the controller's own files, so anyone who can run it gets `detail`. If the controller cannot put it together, `detail` is `{"unavailable": true}` and the rest of the task is still shown.

```bash
forgecommand --json task show "<task-id>"
```

Many refusals that show a task id add a line on standard error with the command to run, such as `Show this task in full: forgecommand task show T-1 --json`. If you typed `--root`, the printed command includes it. Some commands never add the line, among them most `forgecommand assessments` refusals (only a missing assessment step adds it), `forgecommand machine service restart` and the interactive `forgecommand attention`.

The command line keeps a private log in the controller's state folder, in `.runtime/logs/cli`. It records the full result of `task show`, including `detail` and its file locations, even when you did not ask for `--json`. Secrets the controller recognizes are removed, and it can miss one in a form it does not know. The log files stay for 14 days.

## When no model server can take a task

A task can be `READY` while no model server can take it and waiting will not change that. The other ready tasks start
without it. The words about it say first what is wrong, then what you can run. On a page they look like this one, for a
repair task and a single server:

```text
No model here can take this task, so it will not start by waiting:
local-server-1 offers implementation, not 'bounded_repair' and has
capability tier standard (this task needs advanced). If local-server-1
can do this work, do both of these in order: raise its tier with
`forgecommand setup setting capability_tier --endpoint local-server-1
--set advanced`, then give it the role 'bounded_repair' with
`forgecommand setup endpoint add-roles local-server-1 --role
bounded_repair --plan`. Or cancel it with `forgecommand task cancel
task-1 --reason "no model can take it"` and ask for that part of the
work again.
```

The backticks mark the commands, and a page draws those parts as code. What you see names your own servers and task and
offers only the ways on that fit. `forgecommand blockers` lists the task at a terminal.

The commands on a page carry no path. If your controller does not use the default root, add `--root` and its folder
after `forgecommand`. At a terminal, a command that raises a tier already has it, and so do the max risk and role
commands named in the same step. Add it to the others yourself. On a controller with another root, the plan and change-set view, `forgecommand status`, the attention item lines and the Next list of a result print the cancel, max risk and add-roles commands with `--root` and the folder. The commands the add-roles tier refusal, the setup wizard and `forgecommand doctor` print also carry `--root` when the folder is known; the Admin page and the Fleet requalify page keep this sentence instead of a path.

A terminal may send you here when a folder path is too long to show the full commands; add `--root` and the controller's folder to each command shown here.

Raise a server's capability tier only if it can do that work, because a higher tier also lets it be given other work of
that level. From least to most capable, the tiers are `basic` (routine implementation, tests and documentation),
`standard` (analysis, diagnosis, planning and review) and `advanced` (bounded repair and complex implementation). The
setting command shows the change and a digest first and writes nothing:

```bash not-tested=needs-model-endpoint
forgecommand setup setting capability_tier --endpoint local-server-1 --set advanced
```

It writes the change only when you run it again with `--confirm` and the digest it printed:

```bash not-tested=needs-model-endpoint
forgecommand setup setting capability_tier --endpoint local-server-1 --set advanced --confirm "<digest>"
```

A server's max risk is raised the same way, with the risk the words name (`LOW`, `MEDIUM`, `HIGH` or `CRITICAL`). The
first run shows the change and a digest, and the second makes it:

```bash not-tested=needs-model-endpoint
forgecommand setup setting max_risk --endpoint local-server-1 --set "<risk-level>"
```

```bash not-tested=needs-model-endpoint
forgecommand setup setting max_risk --endpoint local-server-1 --set "<risk-level>" --confirm "<digest>"
```

A new server starts at max risk `LOW`, and requests default to `MEDIUM`, so a request at the default has no server until you raise it. The same goes for the number of requests the controller sends a server at once, its slots. A server starts with 1 slot. Raise it only to a number the model server itself allows at once. The slots change uses the same two runs:

```bash not-tested=needs-model-endpoint
forgecommand setup setting slots --endpoint local-server-1 --set 2
```

```bash not-tested=needs-model-endpoint
forgecommand setup setting slots --endpoint local-server-1 --set 2 --confirm "<digest>"
```

The controller reads the new slot count at once, with no restart. The Fleet record keeps the count the server was qualified with and shows the new one after the server's next qualification. You can also choose all three limits when you add a server: `forgecommand setup endpoint add` takes `--tier basic|standard|advanced`, `--max-risk LOW|MEDIUM|HIGH|CRITICAL` and `--slots N`, and the setup wizard asks for each. The tier is your own statement of what the model can do, and qualification does not test it. `bounded_repair` can be declared with `--role bounded_repair` only when `--tier advanced` is given.

Setup tests whether a server takes the developer message role, which is a kind of instruction message some servers accept beside the system message. You can run the same test yourself. It sends one short message that holds no repository data, waits at most 10 seconds, changes nothing and answers `yes`, `no` or `unknown` with a reason:

```bash not-tested=needs-model-endpoint
forgecommand setup endpoint probe-role --url http://127.0.0.1:8000/v1
```

Add `--served-model-id` with the model's name when the server lists more than one model. The test runs only against an `http://` address on a private network, and it never follows a redirect. When you run `setup endpoint add` at a terminal without `--developer-role`, it runs this test, says the result and asks only when the answer is `unknown`. Answer `no` then, which is always safe. Without a terminal, give `--developer-role yes` or `--developer-role no`. A flag you give is never overruled by the test.

The role command plans the change and writes nothing:

```bash not-tested=needs-model-endpoint
forgecommand setup endpoint add-roles local-server-1 --role bounded_repair --plan
```

Giving a server a role this way plans a new Fleet version. After you confirm the plan, that version is qualified, and
you are asked before it is activated. To confirm, read the plan and run the command it prints, which ends in a digest.
[Add roles to a model server](admin-page.md#add-roles-to-a-model-server) does the same from the Admin page. When the words say to do two
or three things in order, start with the tier: the role plan refuses a role whose work needs a higher tier than the
server has.

To let a model server on this machine read pictures, give it the `vision` role the same way, then plan the picture setting:

```bash not-tested=needs-model-endpoint
forgecommand setup endpoint pictures local-server-1 --on --plan
```

Read the plan and run the command it prints, which ends in `--confirm` and a digest. Use `--off` to stop, and `--max-pictures N` (1 to 4) with `--on` to change how many pictures one request carries. The steps are in [Turn picture input on or off](model-server-changes.md#turn-picture-input-on-or-off), and [Turn pictures on or off](admin-page.md#turn-pictures-on-or-off) does the same from the Admin page.

You can also cancel the task:

```bash not-tested=needs-repository
forgecommand task cancel "<task-id>" --reason "no model can take it"
```

Then ask for that part of the work again. If max risk is what stops the task, ask at the lower risk the words name.

## Look at your repositories

A repository is a Git checkout ForgeCommand may work in. Setup registers the first one; see [Set up ForgeCommand with the wizard](setup-wizard.md). List them with their ids, then look at one:

```bash
forgecommand repo list
```

```bash
forgecommand repo show "<project-id>"
```

## A repository is blocked in doctor

`forgecommand doctor` marks a repository BLOCKED when its registered checkout has no local branch with the default branch's name. ForgeCommand works from that local branch, so a clone that has only `origin/main` cannot be used. Create the branch from the remote one, for example `git -C /path/to/checkout branch main origin/main`. If the remote has not been fetched, fetch it first; the message doctor prints names the exact commands.

`doctor` also blocks when another ref in the checkout, such as a tag or `refs/main`, has the same short name as the default branch. ForgeCommand will not start, check or integrate work until only the branch has that name. Rename the other ref.

If the controller refuses its configuration, run `forgecommand setup setting repair`. It lists the invalid entries it would drop and why, and writes nothing until you run it again with `--confirm DIGEST`.

## Add a checkout after setup

A new checkout is registered in two steps, so that you read what will be written before anything is. The checkout must be a Git checkout with a remote named `origin`. `--visibility` is `public`, `private` or `internal`; it has no default, because publication checks rely on it. `--plan` shows the entry, the registry before and after, and a digest, and writes nothing. It ends with status 4, which here means "waiting for your confirmation":

```bash
forgecommand repo add "<path-to-checkout>" --visibility private --plan
```

If the plan says the default branch is not recorded, run the `git remote set-head` command it prints, then plan again. The command names the branch when the checkout knows only one branch of `origin`, or only one of `main` and `master`. Otherwise put your main branch where the command says `BRANCH`; `--auto` asks the remote instead. If it cannot tell the provider from the remote address, add `--provider github` or `--provider gitlab`; use one only when the remote really is on that provider under its own address. ForgeCommand supports only GitHub and GitLab, so a remote on any other host is refused until it does.

If the controller was started with `serve --control-socket PATH`, `repo add --confirm` registers through it while it runs, and no stop or start is needed (`--plan` says so). The service that workstation setup writes has a control socket: `<controller root>/.runtime/state/control.sock`, or, when the controller root is too long for that path, `forgecommand-<digest>.sock` in your user runtime directory. `forgecommand` finds it through `control-socket.json` in the state directory. A long root therefore needs a signed-in session of the service user, or `loginctl enable-linger USER` run once; otherwise setup refuses and says why.

Now write the entry the plan showed. Use the plan's digest and the same options. If the registry, the checkout or an option differs from the plan, nothing is written and you plan again:

```bash
forgecommand repo add "<path-to-checkout>" --visibility private --confirm "<plan-digest>"
```

Then list the repositories to see the new one. A controller without a control socket, for example one started by a unit that an earlier setup wrote, refuses with `NO_CONTROL_SOCKET` and changes nothing. Run setup again and restart the service once to get a socket, or stop the service first:

```bash not-tested=changes-services
systemctl --user stop forgecommand-workstation.service
```

Write the entry as above, then start the service again:

```bash not-tested=changes-services
systemctl --user start forgecommand-workstation.service
```

A folder with no Git yet is answered with the offer to set it up (`NO_GIT`). To let ForgeCommand do it, add `--init` to the same command: for example `forgecommand repo add /home/example/notes --init --plan --visibility private` lists how many files will be committed and their size, the project size limit, what is left out, and each secret-looking file (a key, a password or an `.env` file), which stays out of the first commit unless you name it with `--include-secret-looking NAME` (once per file, and only a name the plan lists). `--plan` writes nothing and ends with status 4; then run the same command with `--init --confirm "<plan-digest>"`. ForgeCommand makes a `main` branch with one first commit in your name and writes nothing outside `.git`, registers the folder as a local-only project (no remote address), and removes the `.git` it made if the registration fails. The digest covers the files, the size limit, the include list and the registry, so a change to any of them needs a new plan. While a controller with a control socket is running, `--confirm` registers through it; if its answer is lost, the `.git` is kept, and you check `forgecommand repo list` and, if the project is not there, run `repo add PATH --plan` (the folder now has Git). A folder that already has a `.git` is refused with `ALREADY_GIT`: add it without `--init`. A Git checkout with no remote at all is added as a local-only project; plain `repo add PATH` shows the exact `--plan` command.

Importing a repository from a Git bundle (`forgecommand repo import-bundle --plan`) puts the checkout on the controller's storage and then shows the `repo add` plan for it. It takes the bundle on standard input, or from a plain file (not a link) with `--from FILE`; the size limit and every check are the same. It also needs `--expected-commit` (the full commit id), `--origin` (the repository's address), `--sha256` (the bundle file's SHA-256) and `--visibility`. Standard input stays the default, so a pipe still works. This page has no example of the piped form.

## Pause and resume a repository

Pausing a repository stops new work from starting in it until you resume it. Nothing is deleted:

```bash
forgecommand repo pause "<project-id>"
```

```bash
forgecommand repo resume "<project-id>"
```

Which repositories may use a cloud connection is a separate choice, and every repository is local-only until you grant it. Granting and revoking are on [Turn cloud access on and off](cloud-access.md#let-a-repository-use-the-cloud).

In the application, an operator can do the same on the Work page: open Options for this request, choose the repository, then choose Pause this repository (Resume this repository when it is paused) and confirm.

## Make and check a backup

Create a backup in a folder you choose. Leave out `--dest` to use the controller's own backups folder. A backup holds a verified copy of the controller's database and your Markdown documents, and three folders of the runtime directory: the request records (`requests`), the files attached to requests (`documents`) and the skill packages (`skills`). The request records, attached files and skills are copied after the database snapshot, so they can be slightly newer than it. Each file in them is listed in the backup with its SHA-256. `--include-config` adds the configuration files, so that a restore gives a complete folder the controller can start from; leave it out for a backup of the database, documents and those three folders only. A configuration file that looks like it holds a secret is left out and named in the backup's manifest.

A backup never holds these, which sit beside the database: the credential key (`state/credential-key`), the machine authority (`state/machine-ca`), the web certificate folder (`state/web-tls`), the identity provider's secret files (`state/oidc`), the private certificate authority files (`state/keys`) and the backup key that proves a backup is genuine (`state/backup-hmac.key`). It also leaves out the other runtime folders that `restore plan` lists, such as `folder-copies` and the earlier backups. `backup create` and `backup verify` print them under "Not in this backup (copy these yourself to restore on another machine):", and mark each secret one. [Copy a backup off the machine](#copy-a-backup-off-the-machine) says how to copy them.

No password, token or key is copied in readable form. The backup does hold password hashes, digests of sign-in tokens and all work text, so store it as you would store the controller's data.

```bash
forgecommand backup create --dest backups --include-config
```

Check a backup before you rely on it. This confirms that the files are complete and unchanged. Use the folder that `backup create` printed after "Backup written to":

```bash
forgecommand backup verify "<path-to-backup>"
```

A backup made by an older release does not hold the request records, the attached files or the skills. `backup verify` and `restore plan` say so, and then you copy `requests`, `documents` and `skills` from the old runtime directory yourself. A registered skill whose package is missing or damaged fails its check, and a step given that skill does not start until you restore the package or unassign the skill.

## What a backup holds, and how to protect it

A backup is a folder with a consistent copy of the controller database, a manifest with the digest of every file, and `manifest.hmac`, a keyed code for the manifest. The key is `<runtime>/state/backup-hmac.key`. It is created on the first backup, sits beside the database and is never inside a backup. The manifest states what the copy contains. `plaintext_secrets_included` is false, and `credential_hashes_included`, `sealed_keys_included` and `work_text_included` are true.

The database copy is the whole database. It has the password hashes and the digests of sign-in tokens and setup codes, so someone who reads them can try to guess passwords offline. It has the stored keys and authenticator seeds in encrypted form. It also has the text of the work: requests, project messages, the audit record and the output of failed checks. Known secret forms in that output are redacted before it is stored, but not every secret has a known form. A backup is written readable only by you (folders 0700, files 0600), and most remote or shared stores drop those modes. Keep backups on storage only you can read, encrypt them with your own tool before they leave the machine, and never keep `credential-key` in the same place as a backup.

A backup also holds your documents folder, `<state dir>/docs/`: the Markdown files that Sync reads, directly in it or one folder below. Links, files that are too big or cannot be read, and files whose content looks like a secret are left out and listed as excluded. A restore puts the documents back, so a Sync afterward does not withdraw them.

## What a backup does not hold

`restore plan` prints these under `copy_by_hand_from_the_old_runtime_directory`. Copy each from the old runtime folder into the same place in the restored one, with the same owner and modes, before you start the restored controller:

- `state/credential-key` (mode 0600) decrypts the stored keys for hosted APIs and SSH machines, the authenticator seeds and the callback signing secrets. Without it, passwords still work, authenticator sign-in fails closed with a plain message, and the stored keys must be entered again. An administrator can clear a person's authenticator with `forgecommand account reset-password NAME --clear-authenticator` so they set it up again.
- `state/machine-ca/` (folder 0700, key 0600) signed the certificate of every enrolled machine, and each machine pinned it. If it is missing while the database records issued certificates, the controller refuses to make a new authority and names the folder to copy, because a new one would silently fail every machine's connection. If the old folder is gone for good, run `forgecommand machine revoke` for each machine and enroll them again.
- `state/web-tls`, `state/oidc` and `state/keys` hold the web address's authority and certificate, the identity provider's client secret and private authority file, and the private authority files that a secured model-server or secret-store address trusts.
- `folder-copies/` holds the old version of every file that a write to a person's own folder replaced or deleted, one folder per write. Without it a restore of such a write names each file, leaves it as it is, and the old versions are gone. It holds people's own files, so keep it private (folders 0700, files 0600).

### If the credential key was exposed

If a copy of the state folder, or of `credential-key` beside a backup, reached someone else, treat every value it seals as known: the stored keys for hosted APIs, the SSH machine keys, the authenticator seeds and the callback signing secrets of automation principals.

1. Make a new value for each stored key where it was issued, such as the hosted API's console. `forgecommand secrets list` names them. For an SSH machine key, make a new key pair on this machine with `ssh-keygen -t ed25519 -N "" -f NEW_KEY_FILE`. On the SSH machine, add a second line to the worker account's `authorized_keys`: a copy of the line that `forgecommand ssh-machine authorized-key --print --machine-id ID` prints, with the same `--worker-program`, `--worker-root` and `--from` you used at setup, and with its key replaced by the text of `NEW_KEY_FILE.pub`. Keep the old line until step 2 is done.
2. Enter each new value with `forgecommand secrets rotate NAME`, typed at the prompt. For an SSH key, name the new key file with `--key-file NEW_KEY_FILE`, or pipe the file in with `< NEW_KEY_FILE`, but not both. The controller checks the new value with every connection and SSH machine that uses it and switches only when every check passes. Then revoke the old value where it was issued, and remove the old line from each SSH machine.
3. Replace each automation principal's callback signing secret and end the old one at once with `forgecommand principal callback rotate --principal PRINCIPAL --overlap 0`. Give the receiver the new secret, shown once.
4. Clear every account's authenticator with `forgecommand account reset-password NAME --clear-authenticator`. The person's password stops working too, every sign-in of the account ends, and a one-time setup code is shown. Give it to the person so they choose a new password and set up a new authenticator.
5. Make a new backup and remove the backups made before the exposure. They hold the old sealed values, and the unchanged key still opens them.

No command replaces `credential-key` itself yet, so the new values are sealed under the same key. The steps make the old values worthless, but whoever holds the key could unseal the new ones from any later copy of the database. Keep the state folder and every new backup private from then on.

## Copy a backup off the machine

A backup that stays on this machine does not protect you from losing this machine. Write down the backup's full manifest digest now, and keep it somewhere other than this machine: it is the one check that a backup you later restore is the one you made, and it proves every file in it. The digests `backup verify` prints in words are shortened; the full one is the `manifest_sha256` value of its JSON form (`database_sha256` there proves the database only):

```bash
forgecommand --json backup verify "<path-to-backup>"
```

Then copy the backup's folder to another machine with a plain copy command. The host `backup.example.test` stands for a machine you control; give the folder that `backup create` printed:

```bash not-tested=needs-remote-machine
scp -r "<path-to-backup>" "backup@backup.example.test:forgecommand-backups/"
```

That copy is not the whole controller. To restore on another machine you also need what the backup does not hold: the list `backup create` printed under "Not in this backup (copy these yourself to restore on another machine):". Copy these from the runtime directory, each to the same place in the new folder before you start it (`restore plan` prints the same list):

- `state/credential-key`, `state/machine-ca`, `state/web-tls`, `state/oidc`, `state/keys` and `state/backup-hmac.key`. These are secret, and the list marks them so. Keep them at least as private as the backup, and better in a separate place from it: a backup together with the credential key opens the stored keys.
- `folder-copies`, the earlier `backups` and the saved settings copies (`setting-change`, `endpoint-add`, `endpoint-telemetry`, `endpoint-upgrade`, `endpoint-remove`, `model-change`, `repo-add`), as far as you want them.
- `config`, when the backup was made without `--include-config`.

The backup key stays on this controller and is in no backup. On another machine the restore plan therefore says the backup cannot be authenticated, and the restore needs the digest you wrote down (see below), unless you also copied `state/backup-hmac.key`.

## Schedule backups

On a source or workstation install, ForgeCommand can schedule backups with a timer in your own account's service manager (a systemd user timer). It does not run as root and needs no `sudo`. It makes a scheduled backup, then removes the oldest scheduled backups beyond the number you choose to keep. The copy off the machine (above) is still yours to make: the schedule only keeps backups on this machine.

Plan it first. The plan changes nothing. It shows both unit files in full, where they go (your `~/.config/systemd/user` folder, or `$XDG_CONFIG_HOME/systemd/user`), the exact backup command, what is kept, and a plan digest. The options are `--every daily|weekly` (default daily; weekly runs on Monday), `--at HH:MM` (default 03:00), `--keep N` (default 7), `--dest DIR` and `--include-config`:

```bash not-tested=changes-services
forgecommand backup schedule plan --every daily --at 03:00 --keep 7
```

The plan exits with status 4 to say it needs your confirmation. When the files and the retention are what you want, apply it with the digest the plan printed. A different file already at either place is never replaced, and the timer runs after the computer was off, at the next start (`Persistent=true`):

```bash not-tested=changes-services
forgecommand backup schedule apply --confirm "<plan-digest>" --every daily --at 03:00 --keep 7
```

Show the schedule for this controller folder, with the next run when your service manager reports it (otherwise "unknown"):

```bash not-tested=changes-services
forgecommand backup schedule list
```

Remove it the same way: the first command prints a plan and a digest, the second stops the timer and deletes only the two unit files ForgeCommand wrote. No backup is touched:

```bash not-tested=changes-services
forgecommand backup schedule remove
forgecommand backup schedule remove --confirm "<plan-digest>"
```

To change a schedule, remove it and plan a new one. Scheduled backups are marked as such. With `--keep 7` the schedule keeps the newest 7 scheduled backups that verify in the backup folder, and removes older ones. Backups you make yourself, pre-upgrade backups and any backup that does not verify (it may be the only copy) are never removed by the schedule. You can use the same flags by hand: `forgecommand backup create --scheduled --keep 7`.

If `systemctl --user` is not available (some servers and containers have no user session), the command says so and writes nothing. Run `forgecommand backup create --scheduled --keep 7` from your own scheduler instead.

## Restore a backup

A restore puts a verified backup into a new, empty folder and never changes the controller you made the backup from. It starts with dispatch stopped, so the restored controller takes no work until you clear the stop. Plan it first. The plan changes nothing; it checks the backup, says whether it could be authenticated, and prints the digest of the plan:

```bash
forgecommand restore plan --from "<path-to-backup>" --into restored-controller
```

Read the plan. Authentication reads yes when this machine holds the controller's backup key. If it reads no, the backup came from another controller: check it against the manifest digest (`manifest_sha256`) you wrote down when you made the backup by adding `--expected-sha256` with that digest to both commands, and stop if the plan does not say it matches. The database digest also works but proves only the database: apply then refuses the backup's configuration and documents until you read the plan's `unverified_files` and add `--accept-unverified-config`. The plan also lists folders a backup never holds, such as the machine authority and the stored-key file; copy each from the old controller's runtime folder into the same place in the new folder before you start it. If you verified the backup some other way, `--accept-unauthenticated` restores it anyway, and the restore is recorded with that assurance level. Pass the same option to `plan` and `apply`. A backup whose code is present and provably wrong is always refused. Without the key, `backup verify` still checks every file digest, but it cannot prove who made the backup. Every file is checked against the verified manifest as it is copied, and a backup folder that changes during the restore is refused with nothing kept. A restore refuses a backup from a newer release and a configuration that would write outside the target. It sets the emergency stop on the copy first and only then migrates and verifies it, so a crash in between never leaves a migrated copy that is not stopped. The plan's last line is the `restore apply` command to run, ending in `--confirm` and the plan's digest. If the backup was made without `--include-config`, the restored folder has no configuration and you must put the controller's `config` folder in it too. Run it, giving that digest:

```bash
forgecommand restore apply --from "<path-to-backup>" --into restored-controller --confirm "<plan-digest>"
```

Check the restored folder. `doctor` reports blocked while the stop is set, which is expected:

```bash
forgecommand --root restored-controller doctor
```

The restored controller is emergency-stopped. When you have checked it and are ready for it to take work, clear the stop with a reason, which goes in the history:

```bash
forgecommand --root restored-controller clear-emergency-stop --reason "Restored and checked"
```

To run the restored folder as the installed service, point the service at it. Plan it first. The plan changes nothing and exits with code 4: it shows the folder the service runs now, the restored folder, the name the old folder is kept under (`.before-restore-` and the time), the items it will carry over from the old folder (only those the restored folder lacks), what stays as restored, and whether the restored controller is emergency-stopped. The restored folder must be beside the service's folder, on the same filesystem, for example `--into <root>-restored`:

```bash
forgecommand restore use-folder restored-controller --plan
```

Apply it when the plan is right. It asks y/N (add `--yes` for a script), stops the service, carries the items over without overwriting anything, moves the old folder aside (it is never deleted), moves the restored folder into its place, starts the service and records the change in the restored controller's history. Add `--no-carry` to list the items instead of copying them, and `--reason` to say why. It changes this machine's services, so check the plan first:

```bash not-tested=changes-services
forgecommand restore use-folder restored-controller --reason "Restored from last night's backup"
```

It prints the way back, which is the same command with the old folder: `forgecommand restore use-folder <root>.before-restore-<time>`.

See [Upgrade later](install.md#upgrade-later) for the backup to take before an upgrade and how to roll back.

## Clean up old files

Cleanup is governed by `config/retention-policy.json`. Every class ships disabled: worktrees, quarantine references, result-transfer files, backups, `runner_directories`, `worker_staging` and `work_projects`. Once you enable a class, an item is removed only when its task is finished (accepted, failed or canceled), a durable copy of its result exists, no publication or human approval is pending, and it is older than the policy allows. Anything that cannot be confirmed is kept. The newest verified backup and the current pre-upgrade backup are always kept, and every decision is recorded permanently. Plan first with `forgecommand gc plan`, which changes nothing, and read the plan. Then apply it with the plan's digest by running `forgecommand gc apply --confirm` followed by that digest.

Rules that protect data you may need:

- Worktrees are removed only with `git worktree remove` and never with `--force`. If Git refuses because the worktree is locked or holds uncommitted files, it is kept. A directory that is no longer registered is removed only after a fresh proof that it is a clean, standalone checkout whose `HEAD` is the planned one and is preserved elsewhere.
- Quarantine references must be well-formed names under the quarantine prefix, and are deleted only if they still point at the value in the plan. A reference left by a rejected result transfer is pruned once it is older than the policy allows and no other transfer of the same attempt uses it.
- Runner directories are the private directories of stopped runners, 1 day old by default. Only directories you own with mode 0700, with no live runner and no terminal operation in flight, are listed, and the check is repeated just before each removal.
- Worker staging is the folder `<runtime>/worker-staging/<job>/` with the packet, repository bundle and documents staged for a machine, 1 day old by default. A folder is removed only when its job has ended and the import decision for its result is recorded. A running job's folder, a partial bundle with no recorded decision, and a folder no job explains are kept.
- Deleted work projects are purged for good once the project's own purge date has passed (`deleted_at` plus its retention days, 90 by default) and a further `min_age_days` have gone by (0 by default). A person can recover a deleted project until that date, and the page offers no purge. To purge, set `"work_projects": {"enabled": true, "min_age_days": 0}` in `config/retention-policy.json`, run `forgecommand gc plan`, and read it: it lists each project by id, purge date and the number of rows of each table, never a name or message text. Then run `gc apply --confirm` with the plan's digest. Each project is purged in one transaction, and one that was recovered or changed since the plan is refused and kept. A purge removes the project's thread, queued instructions, decisions, links, pause history, members and event histories, and keeps a tombstone row and a ledger row. Requests, tasks, attempts, commits and the audit log are not touched. A purge does not reach backups.

`gc apply` takes its own `gc.lock` beside the database, not the controller lock, so cleanup works while `serve` runs. It refuses plainly if another cleanup is running.

## Tell a caller when a job finishes

A program that submits jobs through the Jobs API can get a signed notice when a job finishes or needs a person. Polling stays the authority: a notice only says a read is worth doing now, and a site that never turns callbacks on works as before. What you set depends on how the controller reaches the caller's receiver:

- Over `https`: run `forgecommand principal callback enable --principal example-automation --host receiver.example.test`.
- Over plain `http` on this machine or a private network: turn on the deployment setting `jobs.callback_plain_http` with `forgecommand settings set jobs.callback_plain_http on`, and add `--allow-http` to `enable` for that principal. Both are off by default. Plain http loses confidentiality, since the notice is only a signed pointer with no result in it, and a notice can be dropped, which polling covers.
- Not at all, as at an air-gapped site: leave callbacks off and let the caller poll.

`principal callback enable`, `rotate`, `disable` and `show` run only at the controller's own command line, never over the network, and each is audited with the actor. `enable` makes the signing secret (32 random bytes as lower-case hex) and prints it once. It is stored sealed under the controller key and never appears in a log, an audit row or a read. `rotate --overlap 24h` makes a new secret and keeps the old one for the overlap, at most 7d, so a delivery carries a signature for each. `disable` retires every secret, and deliveries still waiting end `refused`. `show` lists the hosts, the http permission and the ids and times of the secrets, never a secret.

The controller connects only to the hosts listed for the principal, resolves each name again on every attempt, refuses an address it never contacts (link-local, unspecified, multicast, broadcast, reserved), never follows a redirect and gives up on a receiver after 10 seconds. A failing receiver never delays or changes a job, and the job read shows each notice's state and a code for the last error. Deliveries are kept in the database and resume after a restart.

## Programs that checks may run

A check program is refused when you set it and again just before every run, unless it passes these rules:

- It is under `/usr` and given by its full path. It and its parent folders are owned by root and not writable by others.
- Its path passes through at most 8 symbolic links, and each link and target is under `/usr` and owned by root. Name the real program, for example `/usr/bin/mawk` rather than `/usr/bin/awk`.
- A script's first line is `#!/usr/bin/env NAME` with no options, or `#!/ABSOLUTE/PATH` under `/usr` with at most one argument. It names a compiled interpreter that passes the same rules. For a refused Python script, name the interpreter as the program and the module as an argument: `/usr/bin/<interpreter> -m <module>`.

An environment check named `<member>/<name>` means the catalog check `<repository id>/<name>`, where the repository is the one the member is paired with. The entry must be bound to that repository, or the environment is refused when it is previewed and again at dispatch, and the refusal names the check. `forgecommand doctor` (the `policy.check_programs` row) lists stored checks whose program no longer passes. Fix one with `forgecommand policy set check <repository id>/<name> -- PROGRAM [ARG ...]`, then `forgecommand policy set check OLD_ID --remove`. A lint program used for several members needs one bound entry for each member's repository.

## Who the history names

Every row in the audit trail and in a task's history has an actor, the one who made the change. It is one of these:

- A person signed in with a password, as `session:<id>` (`session-<id>` on task rows).
- A device, by the name its token was issued under, such as `reader-phone`.
- The operating-system account that owns the controller's state folder, as `local-uid-<uid>` (`local:uid:<uid>` in some audit rows). The command line and the control socket record it.
- A connected machine, as `machine:<id>`, for what that machine's worker reported.
- `emergency-admin`, the emergency administrator.

When the system acted with no person or machine behind it, the row holds one of five fixed words:

- `controller`: the controller acted on its own. It started or reconciled work, finished a cancel, ended a lease or a sign-in, or applied an expiry or a time limit.
- `agent`: a coding agent holding a lease on this machine asked a question or read the answer.
- `identity provider`: a sign-in through the identity provider, or a change to its groups, made or changed an account. This word appears in the account's created-by and changed-by fields.
- `mounted`: the controller stored a document from the mounted documents folder as a new version.
- `shipped`: the controller stored a guide that ships with ForgeCommand as a new version.

`backup create`, `gc apply`, `upgrade apply` and `restore apply` record `local-uid-<uid>`. For a restore, the uid is that of the account running it, because the new folder does not exist yet. A scheduled backup records the account its timer runs as. On Kubernetes, the chart's backup CronJob, and its upgrade step when that step runs `upgrade apply`, record the account the pod runs as, `local-uid-10001` with the chart's defaults. Rows written before this release keep `operator`.

A new device cannot be named after any of these fixed words, nor `human` or `operator`, which some older rows hold when nobody was named. Capitals make no difference. A new name also cannot start with `local:`, `local-uid-`, `emergency`, `session-` or `session:`. It cannot start with `machine-` or `machine:` either, because the history records a connected machine that way. A device that already has such a name keeps working, and the Admin page shows how to replace it; see [Names a new device cannot take](admin-page.md#names-a-new-device-cannot-take).

Before it writes, a command that changes state checks that your effective user id owns the controller's state folder. It never takes the name from `USER` or `LOGNAME`. It refuses to run while the folder's group or every user can write to it, and tells you to run `chmod go-w` on the folder first. The controller creates the state folder with mode 0700. Older rows keep the actor they were written with, such as a typed name, `local-operator` or `human`, so history can show both the old names and `local-uid-<uid>`.

A name you give with `--actor` is only a label and never replaces the account. `fleet`, `qualification`, `override`, `endpoint`, `machine`, `result`, `adapter`, `environment`, `publication`, `model`, `agent-tool` and `certificates` store it in a separate `OPERATOR_LABEL_RECORDED` audit entry next to the account that acted. `benchmark` and `setup apply` print the label as a note and do not store it. `conformance run` adds `(operator label: NAME)` to the reason.

Web and socket requests record the principal that sent them. Work the controller does on its own records the fixed actor `controller`, so a qualification case's throwaway task is submitted and canceled as `controller`. A job canceled from the API records the job's automation principal and marks the cancel as automation. A plan confirmed under a plan template records that job's automation principal.

## Use a model host's secure front, and set its client certificate

A model server on another machine can be reached through the secure front its model host opens, once that machine is enrolled and holds a telemetry grant for the server ([Keep a model host's telemetry grant running](machines.md#keep-a-model-hosts-telemetry-grant-running)). `forgecommand setup endpoint tls` moves an existing model server to that front, so the change is made and checked by a command. Like the other `setup endpoint` commands it plans first and changes nothing until you confirm the plan's digest. `<endpoint-id>` is the model server's id (`forgecommand setup endpoint list` shows them).

The front's address and port are not typed in. The controller uses the ones it recorded when it signed the front certificate for the machine's current grant. The plan checks that the machine is enrolled and not refused or revoked, that its open grant is for this server, and that the recorded front belongs to that same grant; any of those missing refuses, and the message says what to do. It then reads the model server through the new address, using the controller's own trust settings, and the model it lists must be the one the server's entry records. A different model there is refused, because that would be a different server.

The first time, the controller has no recorded front yet, and it only signs one once the server is already set to https at the front's address, so neither can come first. Give the address the model host's front listens on with `--front`, a literal IP address and port such as `--front 10.42.0.10:8443` (a bracketed address for IPv6, not a host name), and add it to both the plan and the confirm. The plan then does not read the model server, because its front has no certificate yet, and says so. After you confirm, the running controller reads the new configuration by itself before it starts new work (once no worker is running; no restart is needed, and a file that does not load is not used, the controller keeps its last good settings), and signs the front certificate for exactly that address on the machine's next report, about a minute later. Every connection accepts only a certificate this controller signed for that machine and its current grant, so until then the server is unreachable, which is safe, and the Fleet still compares the model's identity before any work is sent. Check it with `forgecommand doctor`. If you gave the wrong `--front`, the server stays unreachable (safe); run the same command again with the right `--front` (plan, then confirm): it replaces the front entry the first run wrote. Once a front is recorded, `--front` is not needed, and if you give it, it must be the recorded one.

The plan shows the server's address before and after (the path after the port is kept), the machine-mode `tls` entry it adds or replaces, any private target it adds, and any older `tls` entry or private target it removes because no other server uses it afterward. One that another server still uses is kept, and the plan says so.

```bash not-tested=needs-remote-machine
forgecommand setup endpoint tls "<endpoint-id>" --machine "<machine-id>" --plan
```

Read the plan, then run the same command with the digest it printed in place of `--plan`:

```bash not-tested=needs-remote-machine
forgecommand setup endpoint tls "<endpoint-id>" --machine "<machine-id>" --confirm "<digest>"
```

The controller presents its own client certificate to the front, which the machine authority issues and renews, so you normally set nothing. To present a certificate you manage yourself, name both files with absolute paths. Both must be regular files the controller can read; naming only one is refused. The key file must not be readable or writable by group or others (run `chmod 600` on it), and the certificate file must not be writable by group or others (run `chmod go-w` on it); the command refuses otherwise and says which. Each file is resolved through any symbolic link first, and the resolved file and the folder holding it must not be writable by group or others and must belong to the controller's user or root; a file or folder that fails says which path, and the `chmod` or `chown` that puts it right. The controller follows the path as you gave it at every connection, so when that path is or passes through a symbolic link, the folder holding the link is held to the same rules too. This is checked when the plan is made and again just before the configuration is replaced. What is not checked or recorded is the contents of the files: the controller reads them again at every connection, because a renewal rewrites them in place, so binding the contents would break every renewal; who may write them is what is checked instead. `--client-certificate` and `--client-key` apply only to a server that already uses machine mode, or can be added to the same command as `--machine`. To go back to the controller's own certificate, or to repair an entry that names only one of the two, clear both:

```bash not-tested=needs-remote-machine
forgecommand setup endpoint tls "<endpoint-id>" --client-certificate /etc/forgecommand/client.crt --client-key /etc/forgecommand/client.key --plan
```

```bash not-tested=needs-remote-machine
forgecommand setup endpoint tls "<endpoint-id>" --clear-client-certificate --plan
```

Confirming keeps the previous file as a backup and records the change beside it. The running controller reads the new file before it starts new work. `forgecommand setup endpoint network --show` lists the targets and `tls` entries afterward.

## Stop at once, and clear the stop

An emergency stop makes the controller take no new work and keeps the evidence. It is audited. Set it when something is going wrong and you want dispatch to stop at once:

```bash
forgecommand emergency-stop
```

Check that it took effect. The status says Emergency stop: yes:

```bash
forgecommand status
```

Work that is already running is not canceled. Clear the stop only when you have found and dealt with the cause. A reason is required and goes in the history:

```bash
forgecommand clear-emergency-stop --reason="<reason>"
```

On the dashboard the same switch is on the safety bar, as [Read the Status page](read-status.md#the-safety-bar) describes. A restored controller starts stopped, as the restore steps above say.

## Tab completion

`forgecommand completion` prints a script that lets your shell finish command names and options when you press Tab. It supports bash, zsh and fish, and it changes nothing until you load the script. To see what it prints for bash:

```bash
forgecommand completion bash
```

Load the script in the way your shell expects.

In bash, run this line in the current session, or add it to `~/.bashrc` to have completion in every new session:

```text
source <(forgecommand completion bash)
```

In zsh, add this line to `~/.zshrc`, after the line that runs `compinit`:

```text
source <(forgecommand completion zsh)
```

In fish, run this once. Fish reads that folder when it starts:

```text
forgecommand completion fish > ~/.config/fish/completions/forgecommand.fish
```

Open a new terminal, or load the script by hand, and type `forgecommand ` followed by Tab to see the commands.

## If something goes wrong

Exit code 1 means the command was refused and nothing was changed, as [Read a command's result](#read-a-commands-result) says. The refusal names what failed and what to do. These are the ones that come up most.

- A command is refused with `CONTROLLER_BUSY` and `holds it. Nothing was changed.` Another process holds the controller lock. If the holder is `serve`, send the request through its control socket or the dashboard, or stop the service, run the command and start it again. Otherwise wait for the other command to finish.
- A command says `Other users can write to the controller state folder`. It cannot trust who you are. Run the `chmod go-w` command the message prints for the state folder, then run the command again.
- A command says `You are uid`, followed by a different uid that owns the state folder. Controller commands are accepted only from the account that owns the state. Run them as that account.
- A command that changes an account, a token or the settings says it is `a decision for a person at a terminal`, with `Nothing was changed.` Run it again from a terminal and answer y. In a script, add `--yes` and read what it prints.
- A command stops with exit code 78 and `forgecommand: unsupported storage:`. The state folder is on a file system that cannot lock reliably. [If something goes wrong](install.md#if-something-goes-wrong) says where to move it.
- `backup create` says `No controller database exists at`, with `so there is nothing to back up. Check --root.` The command looked in a folder that holds no controller. Name the right folder with `--root`.
- `backup verify` or `restore plan` says `does not match its recorded SHA-256; the backup is damaged or was changed`, or `the backup manifest was changed after it was written`. Do not use that backup. Copy it again from where it was made, or use an earlier one.
- `restore plan` says `is not empty`, with `Restore never writes over existing state`. Name a new, empty folder after `--into`. A restore never changes an existing controller.
- `restore plan` says `the backup is at schema`, `newer than this release`. Restore it with the release that made it, or a newer one.
- `restore plan` or `restore apply` says `does not match the SHA-256 you supplied`, `This backup is not authenticated`, or `The SHA-256 you gave proves only the database`. Nothing was restored. [Restore a backup](#restore-a-backup) says which digest to use and when the other options apply. Do not restore a backup you cannot vouch for.
- `restore apply` says `the confirmation digest does not match this restore plan`. Something changed after you planned. Run `restore plan` again and confirm the digest it prints now.
- `diagnose bundle` says `already exists; the bundle never overwrites a file`. Name a file that does not exist yet with `--out`.
- A machine, a skill, a security assessment or a confirmation digest is refused. Those commands have their own sections: [If something goes wrong](machines.md#if-something-goes-wrong), [When something goes wrong](skills.md#when-something-goes-wrong) and [If something is refused](security-assessments.md#if-something-is-refused).

## What only the command line does

Anything you can do at the command line can also be done in the app, except these four cases. Each is for a time when the app is not available yet, or is not the right place.

1. First install: `forgecommand setup wizard`, `forgecommand setup apply` and `forgecommand setup reset` take a machine from nothing to a first working controller, before anyone can sign in.
2. A controller that will not start: `forgecommand setup restore` puts a backup back when there is no running controller to use, as [Restore a backup](#restore-a-backup) describes.
3. Emergency sign-in: `forgecommand admin emergency link` makes a one-time sign-in link when no one can sign in, as [Sign in](sign-in.md#emergency-sign-in) describes. `forgecommand admin emergency init` sets up the emergency administrator and `forgecommand admin emergency rotate` replaces its passphrase; both show the passphrase once, so they stay at the command line on the controller machine.
4. Developer tooling: ten verbs for people who build or test adapters, documentation jobs and benchmarks. They are not part of running the system day to day.

| Verb | What it is for |
| --- | --- |
| `forgecommand assistant-adapter conformance run` | Runs and records the fixed fake-only conformance check for one assistant adapter plan. |
| `forgecommand runtime-adapter conformance run` | Does the same for one runtime adapter plan. |
| `forgecommand verify-docs` | Checks the evidence for one documentation job against a result commit. |
| `forgecommand dispatch-docs` | Asks for one documentation job to be started. |
| `forgecommand benchmark target import` | Records one exact benchmark target from a file. |
| `forgecommand benchmark run` | Records one confirmed benchmark run from its plan. |
| `forgecommand benchmark subject` | Records one registered adapter profile as a benchmark subject. |
| `forgecommand benchmark task-set` | Records a list of task digests with the scorer that marks them. |
| `forgecommand benchmark trial` | Records one trial, from a finished attempt or from explicit values. |
| `forgecommand benchmark annotate` | Adds the human rework seen after a trial. |

### Work the controller does itself

Three older verbs are not in the list above because the controller does their work on its own. They stay available for recovery at a terminal, and the app is where a person normally acts.

- `forgecommand task dispatch`: the controller starts ready tasks by itself. You do nothing to start them.
- `forgecommand ingest-result`: when the controller starts, and in every maintenance cycle, its recovery pass picks up a result left by an attempt that was leased or running. You do nothing to bring it in.
- `forgecommand verify-attempt`: the controller's regular tick collects or re-runs the checks for an attempt that is waiting to be verified, and, while `serve` runs, starts the checks for a result a person has just finalized. You do nothing to run them after finalizing; the verb still works at a terminal when the controller is not running. The tick starts checks only for a result finalized through the app or `task finalize-candidate`; a result finalized any other way is not started by the tick, and `verify-attempt` is what verifies it.

If a task stopped, open Work and use the choices on the stopped task, which are Retry, Retry with directions (or Plan again with directions) and Cancel the task. The same choices are on the Review page and the Agent Map, as [Review](review-page.md) and [Read the Agent Map](agent-map.md) describe.
