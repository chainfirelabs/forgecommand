# Set up with the wizard

Use the setup wizard to take a newly installed ForgeCommand from nothing to an active, qualified Fleet, one checked step at a time.

## Before you start

The ForgeCommand installer (`install.sh`) runs this wizard for you when the install finishes, so most people reach it without typing anything. The [install guide](install.md) covers the installer. If you installed some other way, make sure the `forgecommand` command is on your `PATH` and start the wizard yourself (next section). Once it finishes, [Ask for work](ask-for-work.md) shows how to submit a first prompt.

On Kubernetes, see [Install with the guided installer](install-kubernetes.md#2-install-with-the-guided-installer) in the Kubernetes install guide.

The wizard writes ForgeCommand's configuration and registers your repository and starts its service itself, in the three steps described below, each after your yes. It does not install the program: the installer does that.

You also need:

- a terminal on the machine where ForgeCommand is installed. Several steps ask you to type yes yourself, and some can only be done that way;
- a model server that is already running, either on this machine or on another machine on your private network, with its web address (for example `https://192.0.2.10:8443/v1`; plain `http://10.0.0.20:8000/v1` is the exception, see [Certificates](../operations/certificates.md) and [A model server on another machine](#a-model-server-on-another-machine)). A model server on this machine must be run by one systemd service (a system unit, or a unit of your own user), because qualification reads its restarts and memory from the service manager. A server started in a terminal, with `docker run -d` or by Compose is refused. [A server on this machine runs as a service](#a-server-on-this-machine-runs-as-a-service) shows the one-line command and the unit the wizard can write for you;
- an agent command-line tool installed, with its command name or full path.

The wizard never changes anything without your yes. It shows what will change first, and every step is checked again against the real state each time, so you can stop and come back whenever you like.

> **Note:** The wizard never asks for a key or a password on its own screen and never stores one in its records. A key is typed only at a hidden prompt that a ForgeCommand command shows.

## Start, stop and continue

Start the wizard:

```bash
forgecommand setup wizard
```

It numbers each step ("Step 3 of N") and prints its phase. For each step it first checks the real state and says Done or Not done. If a step is Not done, it does the step, or shows you what it will do and asks. Answer yes or no where it asks; any other reply is asked again ("Please type yes or no."). At a terminal you can correct an answer before you press Enter. Left and Right move the cursor, Home and End go to either end, Backspace works anywhere in the answer, and Up and Down bring back answers you gave earlier in the same run. No history file is written, and an answer typed at a hidden prompt is never brought back. These keys need a UTF-8 locale and a terminal type other than `dumb`. Elsewhere, and when answers come from a pipe or an answers file, answers are read without them. At a terminal, each step that can ask says "Type back at any question to start this step again" under its heading. This holds for every question of the step, including its keep or change question and its yes or no questions: `back` starts the step's questions again with your earlier answers as defaults. It undoes no change you already confirmed, and a command that is asking its own y/N is answered first (anything but yes declines it). A run from an answers file asks nothing and reads no `back`. If a step fails, a menu offers four choices. Type the number, or in the colored look the letter shown (R, C, X or S):

1. Retry: check again and run this step again. Use it after you fix the cause, for example after you start the model server.
2. Change the answer: ask this step's questions again. When a step failed because an answer you typed was refused, the menu has no separate row for this: Retry asks the refused question again, because the same answer would fail the same way.
3. Exit: stop here. Nothing is undone.
4. Start over: forget where you stopped. After a yes, it removes only the wizard's resume record and prints the command to start again. Nothing the wizard set up is undone.

To stop at any time, press Ctrl-C, choose exit or close the terminal. Ctrl-C prints that it stopped with nothing undone, then the command to continue, and exits with status 130. To continue later, run:

```bash
forgecommand setup wizard --resume
```

The wizard keeps a small record of where you stopped in its setup state folder. The record is a bookmark, plus the plain answers you gave (names, paths and yes or no choices); it is private to you, and it never holds a secret or a yes to a change. On resume the wizard says where you stopped and what it will do, for example "Steps 1 to 7 are checked again quietly; you continue at step 8." If the last run finished setup, it says so instead: "Resuming. The last run finished setup; all N steps are checked again quietly." Each earlier step is still checked against the real state but is not asked again. A step that is still done passes with one line ("Steps 1 to 7 are still done."), using the answers you gave then. A step that has since changed is found. The wizard says "Changed since you stopped:" and the step's title. In that step's own box, the NOT DONE line says "This step was done when you stopped, but now ..." with the reason, once. The wizard then asks the step again and offers your earlier answer as the default where it still answers the question. A pick from a numbered list is offered as the number that name has now. A name that must be new is offered only while no other Fleet or server has taken it. Otherwise the step offers its usual default. These lines carry a state badge and are wrapped to the screen width. A yes to a change is never reused: a step that needs to change something asks for your yes again. If there is no record yet, `--resume` tells you to start without it.

A run that just finished. If you start the wizard at a terminal, with or without `--resume`, within 30 minutes of a run that finished setup, it asks one question before anything else: "Setup finished at TIME (Fleet NAME qualified). Start setup again? \[y/N]". TIME is this machine's local time, in hours and minutes, and the part in parentheses appears only when that run qualified a Fleet. Type y to go on as usual. Press Enter or type n to stop: nothing changes, the wizard says "Stopped: You chose Exit. Nothing was changed." and it exits with status 1. A run with `--answers`, or one whose input is not a terminal, is not asked.

Running again. When a step is already Done and none of its answers were given in this run, the wizard shows what it found and asks whether to keep it or change it. The steps that ask are: ForgeCommand configuration, repository, hosted connection, model server, model connection, model jobs and Fleet import. The agent command-line tool step asks for its program on every run and never reuses an earlier answer. At the ForgeCommand configuration and model jobs steps there is nothing to change, so "change" says why they are kept and changes nothing. At the other steps that ask, setup handles the change itself.

When an earlier install is found. Before the first step, the wizard looks for an earlier install: the `forgecommand` command in `~/.local/bin`, the background service unit, or another release folder. A first setup of the same release that stopped partway is not an earlier install: running the wizard again carries on with the steps. Once setup has finished (the Fleet was activated, or setup ended Complete), running the wizard again offers these choices. Within 30 minutes of a finished run, the question above comes first. If it finds one, it lists what it found and offers:

- C Continue, or U Upgrade when the command or the service points to a different release than the one running. Both carry on with the wizard: every step is checked again, and the install step re-points the command and the service to this release after your yes. A service unit with no `PATH` line is rewritten too. Your data is kept. An older release's command is recognized when it runs that release's `venv/bin/python` or `venv/bin/python3`. If the command cannot be read, or does not name a release folder of this machine, the wizard lists that as unknown and offers only R, S, D and X; it never guesses. Neither C nor U runs `forgecommand upgrade apply`; [Upgrade later](install.md#upgrade-later) says when the database is upgraded and how a worker is moved.
- D Delete (remove the program and delete your data) removes the program and deletes the controller data folder. It needs the word `delete`; `yes` is not enough. It refuses, and deletes nothing, if a mounted file system is inside the data folder, if the folder changed after the plan was shown, or if the service is not proven stopped. After it has deleted, it lists the other folders ForgeCommand made (the setup evidence, the worker state folder, and folders an earlier Start over set aside), with size and date, and asks once for `yes` to remove them all; any other answer keeps them.
- R Reset (remove the program, keep your data) shows the same plan as `forgecommand setup reset`, with its digest, and asks you to type `yes`. The plan is checked again before anything is removed; if the machine changed in between, nothing is removed. Your data folder is kept. After the removal the wizard stops and tells you to run `./install.sh` to set up again. With `--delete-data`, the wizard then names the data folder and, after its own `yes`, prints the command that deletes it. It never runs that command; you run it yourself. `--delete-data` applies only to this choice.
- S Start over (remove the program, set your data aside) removes the program in the same way. After you type `yes`, it renames the controller data folder to `<your-name>-removed_YYYY-MM-DD_HH-MM-SS` beside it (older installs' `.removed-…` folders are still offered). It does the same to the setup evidence folder (plans, journals and apply records), so the next install starts fresh and cannot clash with an old record. Nothing is deleted. The summary names both new folders and prints `rm -rf --one-file-system -- <folder>`, which you can run later if you want the old data gone.
- X Exit changes nothing.

The letters are listed alphabetically (orange in a colored terminal), each with a one-line description. Any other answer prints one line asking for one of the letters shown. A run without a terminal, or with an answers file, chooses Exit unless the answers file says `"existing_install": "repair"` (Continue), `"upgrade"` or `"exit"`. Reset, Start over and Delete are never taken from a file.

The summary after the wizard ends. In the styled (colored, interactive) look, the wizard draws its screens in the terminal's alternate screen, so the screens do not stay in your scrollback. Whenever the wizard ends (finished, stopped, failed, Ctrl-C or end of input), it returns to the normal screen and prints a summary. When setup finished, the wizard first clears the visible screen, so the screen shows only the summary and not the installer lines printed before the wizard started; those lines are still in the scrollback, which the wizard never erases. A run that stopped, failed or was interrupted leaves the screen as it was. The summary holds a headline and, when setup did not finish, `Stopped: <reason>`. It then names the step it reached and prints `Done this run:` with one line per step that finished in this run (`- Step 3: <the step>`). An optional step you did not choose, such as the cloud model, is listed with `(skipped)` after its title; a step that was already done and only checked again has no mark. The last line is the command to run next. In a run at a terminal without `--answers`, styled or plain, keys you press after the wizard's last question are dropped when it ends, so they never run as commands at your shell.

Add `--plain` for text with no color or escape codes. Plain output is unchanged and does not use the alternate screen:

```bash
forgecommand setup wizard --plain
```

Plain text is also used on its own when `NO_COLOR` is set, when `TERM` is `dumb`, and when the output is not a terminal. The progress bar at the top shows one triangle for each completed numbered step; set `FORGECOMMAND_SETUP_EMOJI=1` to show a fire emoji instead. To keep the record somewhere else, add `--state-root DIR`. Then use the same `--state-root DIR` with `--resume`; the wizard prints the right command whenever it stops. To forget where it stopped, run `forgecommand setup wizard --start-over`; it removes only the resume record and nothing that is installed.

The wizard ends with the word Complete or Not complete, except after a no to the question about [a run that just finished](#start-stop-and-continue). It exits with status 0 only when setup is complete and with status 130 when you press Ctrl-C. It exits with status 3 when you left out the agent tool on purpose and everything else is set up (see [Set up without the agent tool](#set-up-without-the-agent-tool)). It exits with status 1 in every other case.

| Exit status | Meaning |
| --- | --- |
| 0 | Complete. |
| 1 | Not complete: a step stopped and nothing was undone. |
| 3 | Set up except the agent tool. Not complete. |
| 130 | You pressed Ctrl-C. |

## The steps in order

The wizard goes through eight parts, in this order.

1. Prerequisites.
2. Install and configure (the configuration, then a repository).
3. The service.
4. The model server and its connection.
5. A cloud model for planning and review (optional).
6. The Fleet and its qualification.
7. Activation, then an offer to qualify a new agent tool.
8. The jobs.

### Prerequisites

Four read-only checks: Python is new enough, Git is installed, the check sandbox works, and an agent command-line tool is installed. The wizard asks for the name or full path of the agent tool. These steps change nothing. The first step names everything the machine is missing together, so you can install it all at once. If one fails, the screen says what is missing and what to do. Install it, then choose R (retry). The check sandbox step also needs the system Python at `/usr/bin/python3`, which the worker sandbox runs; a Python found elsewhere does not stand in for it.

The `forgecommand` command does not exist while these checks run: the wizard writes it later, at the install step. Before that, type it with the full path the installer printed after "Command:". To repeat the sandbox check when it fails, choose R (retry) in the wizard, or run `./install.sh` again. Once the install has finished, you can run the same checks yourself:

```bash
forgecommand doctor --prerequisites
```

### Install and configure

This step writes ForgeCommand's configuration for your user. Its check is one fact: the controller's configuration file, `controller.json`, exists in the controller's folder. That folder is `$FORGECOMMAND_ROOT/config` when that variable is set, and `~/.local/state/forgecommand/config` otherwise. The wizard only looks at the file; if it exists, the step is Done and the wizard never writes it again.

If the file does not exist, the wizard asks for the full path of the agent tool the workers will launch. When you named the tool in the prerequisites, its full path is offered as the default; press Enter to accept it. The path must start with `/`. A path that is missing, relative, or not a program that can be run is refused before anything runs.

You are not asked for a configuration folder, because ForgeCommand writes each run's configuration itself. After your yes the wizard creates an empty folder that only you can read, `agent-tool-config`, in the controller's folder (`$FORGECOMMAND_ROOT`, or `~/.local/state/forgecommand`), and records it as `omp_configuration_root`. An answers file, or an earlier run of the wizard that recorded a folder, can still give another one.

The wizard then runs the setup commands for you, in this order: `setup profile`, `setup inspect`, `setup plan --mode CLEAN`. It keeps the profile, the inspection and the plan in its setup state folder, readable only by you. Before anything is written it lists every file the plan creates: the configuration, the launcher in `~/.local/bin`, and the user service unit. Among the configuration files is the eighth managed file, `config/deployment-profiles/beta-2.0-local.json`. It holds the task-routing policy only (no model, endpoint or name). Setup writes it when it is missing and keeps it if it is already there; `setup plan --mode REPAIR` adds it to an account set up before this file existed. Like the other files, it is backed up and rolled back. Type yes to apply the plan. Then it runs `setup apply` with the plan's own digest, and only then. Nothing is written without your yes, and setup never starts a service.

If ForgeCommand is already configured, the wizard refuses to overwrite it and tells you the upgrade path, described in `docs/workstation-setup.md`: write an inspection with `forgecommand setup inspect`, then run `forgecommand setup plan --mode REPAIR` with `--inspection` naming that file. The upgrade path keeps a backup of every file it replaces. The wizard then carries on with the next step.

If the configuration is there but the launcher or the service unit is missing (this is what `forgecommand setup reset` leaves when you keep your data), the wizard does not stop. It runs `setup plan --mode REPAIR --only service`, lists the two files it would write, and writes them only after your yes. It refuses a plan that lists anything else, so your configuration is never rewritten. The service unit keeps the agent program's folder on its `PATH`, taken from the program your controller configuration names. If setup cannot take it from there (for example, the program is gone, or another user can write to it or to its folder), the wizard says why before it asks. It also prints the commands that write the unit again with the folder. A unit rebuilt by the worker-listener step keeps the folder when the unit it replaces had it. A unit that already lost it gets it back when you run `setup inspect` and then plan and apply (or run the wizard), not through the listener steps or `--adopt`. If the service unit is missing and setup's last record of it had the authenticated listener or the worker listener on, the wizard asks a separate question first. The question is "Carry these listeners over into the repaired unit?" It names each listener and its address, and says that a yes opens network listeners on those addresses once the service starts. The default is no. On a no, the wizard lists each listener the repair drops, with the commands that turn it back on. A listener that `setup rollback` took off is never offered. The service step then runs `systemctl --user daemon-reload` before it enables the service, so the new unit file is seen.

### A repository

This step registers the Git checkout ForgeCommand works in, before the service first starts, so setup finishes without stopping the service. Its check reads `config/repositories.json` and is Done when it lists at least one repository; it names their ids.

If none is registered, the wizard asks for the full path of the checkout (for example `/home/example/project`) and for its visibility: `public`, `private` or `internal`. The visibility has no default, because publication checks rely on it and it is not guessed. The wizard runs `forgecommand repo add PATH --visibility VISIBILITY --plan`, shows the entry and the registry before and after, and says that nothing has been written. After your yes it runs the same command with `--confirm` and the plan's digest. A test repository is fine for setup, and you can add more later with `forgecommand repo add`. The checkout needs at least one commit, pushed if it has a remote. A checkout without a remote is registered as local only. A remote, if there is one, must be named `origin`, and publishing needs a remote. If `repo add` says that the checkout has no commits yet or sees no branch of `origin`, make a commit and push it, then choose retry. If it says that the default branch is not recorded, run the `git remote set-head` command it prints, then choose retry. The command names the branch when the checkout knows only one branch of `origin`, or only one of `main` and `master`; otherwise it offers `--auto`, which asks the remote.

If the controller is already running (for example when you resume an older run) and it has a control socket, `repo add --confirm` registers the repository through it, and no stop or start is needed. The service that setup writes has a control socket. Normally it is `<controller root>/.runtime/state/control.sock`; when the controller root is too long for that path, it is `forgecommand-<digest>.sock` in your user runtime directory (`%t` in the unit, usually `/run/user/UID`), and `forgecommand` finds it through `control-socket.json` in the state directory. On a long root, setup therefore needs a signed-in session of the service user, or `loginctl enable-linger USER` run once for that user; otherwise it refuses, says why, and writes nothing.

Only a controller without a control socket (for example one started by a unit that an earlier setup wrote, until setup is run again and the service restarted once) makes `repo add --confirm` refuse. When that controller is the wizard's own service, the wizard says what it will do and asks (answer key `stop_controller_for_change`, default no): stop the service, register the repository, start the service again, and wait for the controller to answer. The service is always started again, even if the registration is refused; if it does not start or does not answer, the wizard shows the last 20 log lines and the `journalctl` command to look further. If you say no, or something other than the wizard's service holds the lock, the wizard does not stop anything. It shows the commands to run yourself, then choose retry: `systemctl --user stop forgecommand-workstation.service`, the two `repo add` commands (`--plan`, then `--confirm <digest>`), and `systemctl --user start forgecommand-workstation.service`.

### The service

This step starts the controller. Its check asks two things: the service manager must say `forgecommand-workstation.service` is active (`systemctl --user is-active`), and `forgecommand status` must answer. If both hold, the step is Done.

If it is not running, the wizard shows the exact command it will run and asks for your yes. Then it runs it, as a plain command and never through a shell:

```bash
systemctl --user enable --now forgecommand-workstation.service
```

That starts the controller as a background service for your user, and starts it again at each login. It never uses `sudo`. The wizard then waits up to 30 seconds for the controller to answer, and reports Failed with the reason if it does not. A new controller is not paused, but it takes no work until a Fleet with fresh qualification is active, so starting it runs no work.

If there is no user service manager (for example the terminal was not opened in a normal login session), the wizard says so and gives the fix. Log in through a normal session (a desktop login, or `ssh` to the machine), then run:

```bash
loginctl enable-linger $USER
```

and choose retry. This release needs a user service manager for the controller.

### The sign-in page (optional)

On a workstation install that no other machine is attached to (the service unit has no worker listener), the wizard asks: "Open the sign-in page on this machine, at 127.0.0.1:8766, and then make the first administrator account?" The default is yes, so pressing Enter goes on to the plan below. Nothing changes until you say yes to that plan. If you answer no, nothing changes and the dashboard opens on this machine only.

When other machines are attached (the unit has a worker listener), and in a container or Kubernetes install, the wizard asks "Must people reach the dashboard from other machines?" instead. The default there is no. In an answers file the default is also no, whatever the install.

If you answer yes, it asks two more questions. First, where the sign-in listener answers on this machine. The default is `127.0.0.1:8766`, and your proxy or tunnel forwards to it. Second, the dashboard addresses people type in their browser, such as `https://dash.example.test`. Type it the way a browser shows it: one final `/` is taken off and the wizard says so, and any other path is refused with the part to remove and the form to type. The default is `none`, so the start line carries only the addresses you type. Then the wizard shows the plan from `forgecommand setup api-listener`: the unit, the start line before and after, how signing in works, the restart, the health check and how to undo it. After your yes it makes the plan again and checks that nothing changed. Then it writes the unit and restarts the controller service. If the restart or the check fails, it puts the old unit back and restarts the service with the old settings.

The listener starts only after someone has a way to sign in. If there is no account yet, the wizard offers to make the first administrator account. It asks for a name (`none` skips this), then runs `forgecommand account create` and `forgecommand account setup-code`, and each of them asks its own yes or no. The setup code is shown once, on your screen only. It is not kept in the wizard's resume record, and the command's log hides it. If you answer no to either one, the wizard says what was not made and prints the command to run later.

Addresses already saved in the settings stay allowed. If you type one of them again, the wizard copies it onto the controller's start line and says so, so it then sits in both places. If you press Ctrl-C or the input ends at the name prompt, the step is not Done. The next run of the wizard asks for the account again and restarts nothing. If the listener is already on and an account exists, this step says so and asks nothing. With `--resume`, the wizard asks for your yes again before it restarts anything. In an answers file, the inputs of the `remote-dashboard` step are `remote_dashboard`, `api_listen_address` and `dashboard_origins`, and the restart needs `"turn_on_api_listener": true`. An answers file never makes an account. In the container install the wizard stops and shows the `settings.sh` commands to run on the host. In the Kubernetes install the listener is a setting of the install, so you change it on your machine, where the install was set up.

### Read the dashboard through an SSH tunnel

The dashboard stays bound to `127.0.0.1` and rejects a non-loopback bind. To read it from another computer, use a separate authenticated reverse proxy or an SSH tunnel, and never expose the port directly. From the other computer, run `ssh -L 8765:127.0.0.1:8765 USER@HOST`, with your account name and the controller machine's address in place of the two words. Then open `http://127.0.0.1:8765/` on that computer. If you changed the port, use that port in both places.

This dashboard is read-only. To ask, approve or cancel work from another computer, turn on the sign-in listener as described above.

A tunnel arrives from the controller's own machine, and the controller believes the `X-Forwarded-For` header from a peer on its own machine. Behind a tunnel, the sign-in wait and the audit source address are per real person only when a declared proxy that sets the header is in front. Otherwise whoever uses the tunnel can choose the address the controller records.

### Use another dashboard port

The service serves the dashboard on its default port of this machine. When another program already holds that port, or you want a second ForgeCommand under another account, give the service a different port. The port is part of the unit file that setup writes and later checks, so change it with setup and never by changing the unit by hand.

An answers file names it in the configure step as `dashboard_port`. For a service that is already set up, make a service-only repair:

1. Run `forgecommand setup inspect --dashboard-port 8800 --json` and keep its output as `inspection.json`.
2. Run `forgecommand setup plan --inspection inspection.json --mode REPAIR --only service --json` and keep its output as `plan.json`.
3. Read the plan, then run `forgecommand setup apply --plan plan.json --confirm DIGEST --confirm-id ID` with the digest (the `payload_sha256` value in `plan.json`) and each confirmation id the plan lists.
4. Run `systemctl --user daemon-reload` and `systemctl --user restart forgecommand-workstation.service`.

The port is a whole number from 1024 to 65535 and differs from the port of any other listener of the service. If you leave the option out, the current port stays. `--dashboard-port 8765` goes back to the default. `setup inspect` refuses a port that another program holds on this machine's loopback address, unless the unit file already names that port. For a port other than 8765, `setup apply` checks again before it changes anything. A new setup that names no port uses 8765 without the check. If the service does not come up, `ss -ltn` shows whether the port is in use, and `journalctl --user -u forgecommand-workstation.service` shows the error.

The unit's `PATH` needs the folder of your agent program. `setup inspect` reads the program from `controller.json` when you give neither `--omp-executable` nor `--omp-configuration-root`, the file, the program and their folders belong to you or the system administrator, and no other user can write them. Otherwise it says why and prints the command to run with `--omp-executable`.

The service restarts after a crash five seconds later and stops retrying after five starts in 300 seconds. A stop you ask for with `systemctl --user stop` is not restarted.

### Turn the listener on without the wizard

On an existing workstation install, `forgecommand setup api-listener` makes the same change by itself. Ask for the plan first, then confirm it with the digest the plan prints:

```bash not-tested=changes-services
forgecommand setup api-listener --origin https://dash.example.test --plan
forgecommand setup api-listener --origin https://dash.example.test --confirm "<digest>"
```

The plan changes nothing. It shows the service's start line before and after, the dashboard addresses, how people will sign in, the health check and how to undo the change. The confirm writes the service unit, reloads the user service manager, restarts the controller service and checks that the listener came up. If any of that fails, it puts the old unit back and restarts the service with the old settings. If the unit changed after the plan, or a way to sign in appeared or went away, the confirm is refused and you ask for a new plan. A unit that was changed outside setup is refused, and the message lists the lines that differ.

- `--address 127.0.0.1:PORT` is where the listener answers. The default is `127.0.0.1:8766`, and `[::1]:PORT` also works. It cannot be the dashboard's own port or the worker listener's port.
- `--origin` is a dashboard address as people type it in a browser, `scheme://host[:port]` with no path. Repeat it for each address. Leave it out to keep the addresses the service allows now. A later `--origin` replaces all of them.
- `--no-origins` takes every dashboard address off the start line and keeps the listener on at its current address. It goes through the same plan, confirm, health check and undo. It is refused together with `--origin` or `--address`, and while the listener is off.

Addresses added on the Admin page Settings card Dashboard addresses behind a proxy are kept in their own list. Removing one there does not change the start line, so an address that is also on the start line stays allowed until `--no-origins` takes it off. In a container install, unset `FORGECOMMAND_API_ALLOW_ORIGIN` in the compose environment and start again. In a Kubernetes install, change the chart value `listener.allowOrigins` and run `helm upgrade`.

The listener starts only once there is a way to sign in: an active access token, an account with a password or an unused setup code, or an identity provider. The confirm reports `LISTENING` when one exists and `WAITING_FOR_SIGN_IN`, with the commands to run, when none does. The listener then starts by itself when a way to sign in appears. When no account exists and you confirm at a terminal, the command offers to make the first administrator account as the wizard does. With `--json`, or without a terminal, it prints the two commands for you to run.

After either path, `forgecommand doctor` prints a line for the authenticated listener with its address, the allowed dashboard addresses and how many active read tokens exist.

### Put a reverse proxy in front of the listener

On a workstation the sign-in listener answers only on its own machine, and it accepts only loopback addresses from setup unless the controller serves https itself. People on your network reach it through a reverse proxy or tunnel that you run on that machine. ForgeCommand does not install or check the proxy. The proxy handles the network and TLS, and the controller still checks who is signed in, what they may do and how large each request may be. The listener speaks plain HTTP, so serve the dashboard over https at the proxy, because the `Authorization` header carries a secret.

Forward every GET and HEAD request, because every read needs a credential. For POST, use one rule for the whole `/api/v1/` prefix with a body limit of 512 KiB (524,288 bytes), then add an exact rule only where a path needs something else:

- `/api/v1/documents` takes a whole file and needs a limit of 10 MiB.
- `/api/v1/uploads` takes a whole file and needs a limit of 1 MiB.
- If the proxy limits how often one client may POST, give `/api/v1/sign-in`, `/api/v1/sign-in/emergency-link` and `/api/v1/step-up` a rule of their own, because those are the paths where someone could guess a password or a code. Allow at least 30 requests a minute elsewhere, which is the controller's own limit for each token or signed-in browser.

Do not list the allowed POST paths one by one. The dashboard gains new paths as it grows, and a fixed list turns each new feature into a refusal that looks like a broken page. The controller answers 404 for a path it does not serve and checks the size limit and the credential on every path it does.

The proxy must pass these on:

- `Host`: set it to the address the proxy forwards to, such as `127.0.0.1:8766` (`localhost:8766` also works). Any other Host, unless it is a host name you allowed, gets `400 invalid_host`, and a browser gets a page headed "This address is not one this controller serves".
- `Origin`: pass it on unchanged. The browser's address must be a dashboard address, given with `--origin` or added on the Admin page. Otherwise every action is refused with "Cross-origin requests are not accepted by this controller."
- `Authorization`: pass it on unchanged. The dashboard sends its sign-in session or token in this header and uses no cookies.
- `X-Forwarded-For`: add the client's address. The controller believes it from a proxy on its own machine, and from a proxy on another machine only when that proxy is listed in the `trusted_proxies` setting, which the controller reads when it starts. Without it, every request seems to come from the proxy, the audit trail shows the proxy's address and the sign-in waits never start.
- `Content-Length`: keep it. The controller refuses a chunked or upgraded POST.

Pass the controller's answers back unchanged, including the status, the body and headers such as `Retry-After` and `WWW-Authenticate`, and also the `X-ForgeCommand-Data-Boundary` header. Do not cache anything under `/api/v1/`.

When a request other than GET or HEAD gets an error that is not ForgeCommand's own reply, the page says "A proxy or other server in front of ForgeCommand probably refused this request" for a 4xx status other than 429 and asks you to have the person who runs that server allow the address. A 4xx answer says nothing was changed. For a 5xx status it says the request may have reached ForgeCommand and asks you to check before you try again. For 429 it asks you to wait a few minutes. A refused read is reported the same way and does not send you back to sign in. When someone reports these words, look first at the proxy's rule for the path the message names.

### The model server

The wizard asks:

- A short name for the model server; it may run on this machine or another. The default is `model-server-1`. Use letters, digits, dots and dashes. You are asked for it once: the connection, the Fleet and the deployment reuse it, and the wizard shows them as one line each (`connection: model-server-1 (how agents reach the server)`, `Fleet: ... (the set of models qualified together)`, `deployment: ... (what the controller runs now)`). Type `change` to edit exactly one of them. With more than one model server declared, you pick by number.
- Whether to also use this server for the jobs: planning, review, approval advice and answering questions. The default is no. See "Jobs on the model server" below.
- Which worker roles a new server takes, asked after the three limits below. A worker role is a kind of task: `implementation` (always included), `test`, `documentation`, `refactor` and `verification`. Type 1 for all five (the default), 2 for implementation only, or 3 to answer yes or no for each of the other four. `bounded_repair` is not offered, because it needs capability tier `advanced` and setup adds a server with tier `basic`. A server that is already declared keeps the roles it has. To add a role later, see [Add a role to a model server](model-server-changes.md#add-a-role-to-a-model-server).
- The server's address. Write a web address such as `https://192.0.2.10:8443/v1` (verified HTTPS, the normal choice for another machine) or `http://10.0.0.20:8000/v1` (plain HTTP, only for a machine you reach knowingly), or just the machine's IP address. A machine name also works: the wizard looks it up and you choose one address, as described below. When you leave them out, port 8000 and the path `/v1` are used.
- Three limits, which you read from the model server's own settings. Nothing is guessed. "The server's context window in tokens" (for example 65536) must be at least 32768, which the implementation job needs; a smaller number is refused with a plain message before anything runs. "The most tokens it will produce in one reply" (for example 8192) must be smaller than the context window. The developer message role (a kind of instruction message some servers accept beside the system message) is tested, not asked: the wizard sends the server one tiny request that carries a developer message and no repository data, waits at most 10 seconds, and says the result in one line. It asks you yes or no only when the test cannot decide, for example when the server gives no answer, and then no is always safe.
- Three more answers, each with a default and a line saying what it means. The max risk is the riskiest request this server may take: LOW, MEDIUM, HIGH or CRITICAL. The default is LOW, and requests default to MEDIUM, so a server left at LOW holds them until another server or a higher max risk exists. The slots are how many requests at once the controller sends this server: a whole number from 1 up, default 1, and the model server itself must allow that many at once. The capability tier is your own statement of what the model can do (basic for routine implementation, tests and docs; standard for analysis, diagnosis, planning and review; advanced for bounded repair and complex implementation). It defaults to basic, and qualification does not test it. To change any of the three later, see [Administer from the command line](administer-from-the-cli.md) or the Model servers card on the Admin page.

ForgeCommand stores one exact IP address, never a name, because a name can change what it points at. If you give a name, the wizard looks it up, lists every address it points to, and asks you to type the one you accept. If you give the IP address yourself, there is nothing to choose.

Only two kinds of address are accepted:

- this machine: exactly `127.0.0.1` or `::1`;
- a private network address: `10.0.0.0/8`, `172.16.0.0/12`, `192.168/16` (that is, 192.168 followed by any two numbers) or `fc00::/7`.

Anything else is refused with the reason: a public address, a link-local or multicast address, and any other spelling of loopback such as `127.0.0.2`. A public address would send your prompts and code across the internet.

The wizard then contacts the server to read the model it lists, and shows the exact change to the controller's configuration. The server must be running at this point. If it lists more than one model, the wizard shows them and asks which one to record. Type yes to apply the change, or anything else to stop. Nothing has changed until you type yes.

A server on this machine must be run by a systemd service; the model server step checks that before it asks for the limits ([A server on this machine runs as a service](#a-server-on-this-machine-runs-as-a-service)).

After "Added." the wizard says that the model's identity (the program that serves it, its build and configuration) is recorded as unspecified: setup does not guess it. Record it with `forgecommand model change --endpoint ENDPOINT_ID --actor NAME --reason TEXT`, which reads it from the server and shows a plan first.

One address, one server. A new server at an address another declared server already has is refused, because it is the same server: the same scheme, host and port, and a `/v1` or `/` at the end does not make it another one. The wizard names the server that has the address and asks "Retire the model server 'NAME' first, so 'NEW' takes its address?"; without that yes nothing is added. To use the server as it is, choose keep (or give its name); if only the model on it changed, use `forgecommand model change --endpoint ENDPOINT_ID`.

On an Upgrade the declared model servers are kept as they are, and the step says so before it asks anything: "Upgrade keeps the declared model servers as they are: NAMES. Choose change to retire or replace one in this step: each change shows its plan and asks for your yes."

Change lists the declared servers and asks "Retire the model server 'NAME'?" for each (each retirement shows its own plan and asks for your yes), then "Add a new model server in this step?". A retirement that is refused, or not confirmed, is said plainly: "'NAME' was NOT retired and is still declared.", with the reason and how to retire it. An answers file never retires on an Upgrade; a `retire_NAME` answer is named as not done, with the same way to do it. A later `forgecommand setup wizard --resume` keeps them the same way, read from the controller: "This run keeps the declared model server as it is: NAME." It never asks for a new name there.

The steps after this one use the server you entered in this run without asking again: "This step is about the model server 'NAME', added just now. The others are left as they are:", each with a label. A retired server is never listed. When no server was entered in this run and several are declared, the step asks "Which model server is this step about?" and labels each one the same way. The server, Fleet and qualify steps use one label rule. The label says whether the server is the primary ("the primary" or "not the primary") and lists every Fleet it is in, the active one first and marked. For example: "the primary; in Fleets NAME (active), NAME", or "not in any Fleet". Enter picks the primary. A server declared at the same address as another one (the same scheme, host and port; a /v1 or / at the end does not make it another one) is not offered as a choice. The step says "'NAME' is a duplicate of 'NAME': the same address (ADDRESS), so it is not offered as a choice." and asks "Retire the duplicate model server 'NAME'? It is kept unless you say yes." A yes shows the retirement's own plan and asks for your yes.

The Fleet step does the same when several imported Fleets include the server (for example one Fleet per earlier model change). It uses the Fleet imported in this run, else the active Fleet, without a question ("This step is about the Fleet 'NAME' (active), which includes the server NAME. N earlier Fleet versions that include it are left as they are."). When both exist, the wizard offers those two and lists the earlier versions only when you pick "more".

The qualify step qualifies the server chosen at the Fleet step and says so: "Qualify 'NAME' for Fleet 'NAME' (chosen at the Fleet step)."

It asks "Qualify a different model server?" (no is the default) and shows the list only on a yes. Before a Fleet qualification it reads `forgecommand agent-tool status`. If the configured agent tool is an unqualified candidate, it says so in one line before the run: "The configured agent tool is an unqualified candidate (REASON); the worker roles in this qualification run with it."

When the run fails, the message ends with "Open question: the agent tool.", because a worker role may have failed because of the agent tool rather than the model server.

Replacing a server the active Fleet holds. A Fleet version never drops a server that is still declared, so the Fleet step refuses it once, with one next step. At a terminal it first offers the real replace path: "Record 'NEW' as a new Fleet instead?"

On a yes the new set is imported as a new Fleet under the next free name (its own plan and yes). The next steps qualify it and ask before activating it, and the active Fleet keeps serving until then. Once the new Fleet is active, retire the old server at the model server step (choose change there).

A Fleet recorded earlier is used again. Before the Fleet step records a new Fleet at a terminal (to replace a server, because the active Fleet holds the name, or to add servers), it looks for an imported Fleet that already holds exactly the same thing. That means everything in its newest version is the same apart from its name, it has never been activated, and it is not qualified. It then asks "Use Fleet 'NAME' instead of recording another?" (yes is the default). On a yes nothing is imported, and the next steps qualify and activate that Fleet. When the controller cannot confirm every one of these, no Fleet is offered. An answers file is not offered this.

An upgrade that raises the qualification suite keeps the active Fleet serving until its qualification expires: when nothing else in the Fleet changed, the Fleet step says "Fleet 'NAME' keeps serving; its qualification is valid until DATE. This release qualifies with suite version N; to move to it now, record a new Fleet and qualify it (choose Change); otherwise you are asked again when the qualification expires."

When something else changed, it names what (the model server, the model, the address, the roles, the deployment name, or this release's qualification suite and health limits) and offers the next free Fleet name in the step. Press Enter to use it or type another free name, then say yes to its plan.

When you choose change on a step that finds something of yours, setup handles the change itself and never sends you away to do it. At the approved locations step it asks whether to add a folder or remove one, shows the command's own plan, and applies it after your yes. At the model connection step, and at the cloud provider and agent program connection steps, it asks "What to edit: label, model, effort, or nothing". Nothing is the default and keeps the connection as it is, and effort is offered only for a kind that has effort levels. The current value is the default of the next question, an effort is picked by number or name from the kind's own levels, and taking the default changes nothing. A change runs with the command's own yes. At the repository step it registers another checkout with the same plan and yes as the first; a registered entry is not changed in place. At the job lists step and the configuration step there is nothing to change (the jobs follow the roles the model server declares, and an existing configuration is never overwritten), so change says so in one line and keeps it.

### A server on this machine runs as a service

For an address on this machine (`127.0.0.1` or `::1`) the model server step first finds the systemd service that runs the server, before it asks for the limits. The qualification step makes the same check later. A server that no systemd service runs is refused here, and nothing is declared. The message names the one-line command that starts the server as a user service instead, for example `systemd-run --user --unit model-server -- /usr/local/bin/model-server --host 127.0.0.1 --port 8000`. After `--` goes the line you start your server with, beginning with the program's full path. Stop the server you started in the terminal first, because it holds the port. A server started this way stops when you sign out unless lingering is on (`loginctl enable-linger USER`).

To keep the server across restarts, the wizard writes a user service unit for it if you say yes to "Write one?". It asks for the command that starts the server, shows the whole unit and where it goes (your user unit folder, `~/.config/systemd/user/forgecommand-model-NAME.service`), and asks "Write this unit and start the service?". On a yes it writes the unit, runs `systemctl --user daemon-reload` and `systemctl --user enable --now forgecommand-model-NAME.service`, and checks that the service now runs the server. For a server called `model-server-1` the unit is:

```text
# Written by `forgecommand setup` for the model server model-server-1. Setup replaces it only while it is unchanged; stop it with `systemctl --user disable --now forgecommand-model-model-server-1.service`.
[Unit]
Description=Model server model-server-1 (written by forgecommand setup)
After=network-online.target

[Service]
ExecStart=/usr/local/bin/model-server --host 127.0.0.1 --port 8000
Restart=on-failure
RestartSec=10

[Install]
WantedBy=default.target
```

The wizard never replaces a unit it did not write, or one that was changed after it wrote it; it names the file and stops. It replaces its own unchanged unit only after the same question. A command with characters a unit file cannot hold without special quoting (such as `$`, `%` or spaces inside one word) is refused; write that unit yourself. From an answers file, the `model-server` step takes the offer only when it gives `write_model_service` and `confirm_model_service` as exactly `true` and the command as `server_command`. If the server takes a while to load its model, the wizard says the service started and asks you to choose retry when the server answers.

### A model server on another machine

Qualifying a server on another machine reads its restarts, out-of-memory kills and swap use from that machine, through a ForgeCommand worker enrolled there. This controller never connects to that machine; its test requests go straight to the server. The wizard does the whole job in one step, one action at a time, and tells you when to go to the other machine. Call the controller A and the machine that runs the model server B (the model host). Read [A model server on another machine](install.md#a-model-server-on-another-machine) first: it lists what must be true on B before you start.

Who does what, in order:

1. A: the wizard turns on the worker listener if it is off, and makes a one-time code.
2. B: install the worker and run its setup with that code.
3. A: you check B's key fingerprint, and the wizard gives B its telemetry grant.
4. B: setup checks the model server, writes the services file (with `sudo`) and installs the worker as a user service.
5. A: the wizard waits for B's service report, then qualifies the server.

How to trust the server. When the address starts with `https://` and is not this machine, the model-server step first asks "How to trust the server (1-4 or the word)", because the server's certificate is pinned and becomes the only thing ForgeCommand trusts for it. The answer is one of these four, and 1 is the default:

1. `fingerprint`: the SHA-256 fingerprint you read on the server's own console.
2. `pem`: a file with the server's certificate, copied from the server.
3. `ca-pem`: a file with the certificate authority that issued the server's certificate.
4. `discover`: trust whatever certificate the server shows first. This is unverified, so the wizard warns you and asks you to type yes; compare the fingerprint it then shows with the one on the server before you confirm.

The question has no plain HTTP choice. A plain `http://` address to another machine is a different answer, taken with the plain HTTP statement. The wizard shows the certificate it read (subject, alternative names, expiry, fingerprint) before you confirm. [Certificates](../operations/certificates.md) says what each certificate is and how to renew it. The answers-file keys are under "Run it without prompts" below.

On A: the listener, the name and the code. If the controller's worker listener is off, the wizard asks for B's network address (a number such as `192.0.2.5`, not a name). It runs `forgecommand setup worker-listener --model-host IP --plan` and shows the plan (the unit, the start line before and after, the restart, the health check and how it is undone). After your yes, it applies the plan, restarts the controller service and waits for it to accept connections. If B's address is an address of this same machine, the listener goes on `127.0.0.1:9443` (this machine only) unless you give another loopback or local address with `--address`. If the listener was already on, the wizard asks whether to restart the controller service, because a controller that started before the model server was set up does not know the server and sends B no grant. If you answer no, it gives you the exact `systemctl --user restart` command to run yourself. Then it asks for a name for B (lowercase letters, digits and dashes; default `model-server-1`) and, after your yes, makes a one-time code. The code works once and lasts about an hour. It is shown once and is not saved anywhere, so copy it before you go on. The wizard then waits for B to enroll (Ctrl-C stops the wait and leaves the code valid until it expires). If you stop, `forgecommand setup wizard --resume` carries on; it makes no second code for a machine that already enrolled, and it asks before it replaces a code that is unused.

On B: install and run the worker setup. Run this as an ordinary account, not root (setup refuses to run as root). B needs no controller of its own:

```bash
./install.sh --worker
```

This installs only the worker, in `~/.local/share/forgecommand-worker/<release>`, and starts `forgecommand-worker setup`. Where ForgeCommand's worker is already installed, run `forgecommand-worker setup` directly. If setup stops, run the same installer command again, or `forgecommand-worker setup --resume`; the message that stopped it names the exact command. Setup asks:

1. What the machine is for. Choose 1, "This machine only serves a model to ForgeCommand". (Choose 2 for a machine that also runs agents: setup then enrolls it and prints the approval command, and none of the model-host steps below apply.)
2. The controller's worker address as `HOST:PORT` (the wizard on A printed it).
3. The one-time code, with the typing hidden. Never put the code in a file, a chat or a command line.

It then tests the machine. A model host runs no agent, so the checks for the agent's sandbox are shown as "not needed" and do not stop setup. It enrolls the machine and prints "This machine's key fingerprint ends:" followed by 16 digits in two groups of 8. Keep that screen. B is now quarantined and has no work. Setup then waits, asking the controller every 10 seconds for up to about an hour, until an administrator grants B telemetry.

On A: check the key and make the grant. When the wizard sees that B has enrolled, it shows B's self-test and asks for the 16 digits. Type them as B shows them (spaces and case do not matter). The wizard does not print them. If they match the key the controller signed, it shows the grant command and, after your yes, runs it and reads the grant back from the controller. A grant is not an approval: B stays quarantined, gets no work, and the grant ends after one year (365 days, the longest allowed). Status warns a week before it ends, and [Keep a model host's telemetry grant running](machines.md#keep-a-model-hosts-telemetry-grant-running) says how to renew it. If the digits do not match, nothing is granted. Revoke the machine as the message says, then choose retry to make a new code. A run from an answers file cannot make this grant, because a person must type the digits.

On B: the model server. When the grant arrives, setup prints what the controller granted (the endpoint, the model, the port, the context size and the output-token limit). If it keeps waiting with no grant, check on A that the endpoint's address has the server's real port and that an output limit is set (the controller sends no facts without both). Fix it in the wizard's model step (choose "change the answer"). Setup then asks for the address where the server answers on B, with the port from the grant (press Enter for `127.0.0.1`). It fetches `/v1/models` from that address, with no proxy and no redirect, and checks that the granted model is listed. A server that listens only on `127.0.0.1` passes this check on B, but the controller on A cannot reach it unless a forward on B's private address leads to it; see the install guide. With such a forward, keep `127.0.0.1` here, so that setup finds the service that runs the real server, not the forward. The controller's own check later decides. When the check passes, setup writes the endpoint to the worker's `worker.json`. You do not edit that file. Setup then asks for the private address of B on which the controller reaches the model (a number such as `192.168.1.20`). Enter or `skip` keeps no TLS front, and the controller then needs `insecure_network` to use the model over plain HTTP. Setup writes the answer as `front_address`. Stop an old forwarder on that address and port before setup: setup refuses an address and port that another process already holds, and the TLS front takes the private address while the model server stays on `127.0.0.1`.

Setup then looks for the service that runs the server. It finds the program that listens on that address and port with `ss`, follows it to its systemd control group, and shows what it found. For example:

```text
The program listening on 127.0.0.1:9000 is /usr/bin/example-server (process 1234), run by the system service example-model.service.
Is example-model.service (system service) the one that runs this model server? [y/N]
```

Answer `y` only if that is the service that runs your model server. Anything else records nothing. A key pressed while setup was still working is discarded, so it cannot answer for you; an empty or unclear answer is asked again (three tries, then it counts as no). On a no, or when setup cannot tell which service it is, setup asks you to type the service's name and whether it is a `system` or a `user` service (for example `model-server.service`). It checks the name with the service manager (read only: the service must exist, be running and not be started by a socket unit), shows what it checked and asks for a `y` before it records anything. A name that fails the check is explained and asked again (five tries); nothing is written then. Without a terminal setup stops and names `forgecommand-worker setup --resume`. You never edit a file by hand. For a server in Docker, setup shows the container's name and the service that runs it in the foreground. It refuses a container that has a restart policy or that belongs to a Compose project. It refuses one that no single systemd service runs in the foreground (`docker run --name <container-name>` without `-d`, or `docker start -a <container-name>`), and says which. It also refuses a service started by a socket unit, a process of another account that it cannot see, and a server behind a proxy or forwarder. In each case the message says what to change and how to continue.

The sudo password prompt. The worker reads a list of the services it may report on from a file owned by root, `/etc/forgecommand-worker/machines/<machine-id>/services.json`. Setup shows the file's exact text and its digest, then the exact commands it would run with `sudo` (copy a private file into place, check its digest, then move it). Setup does not run anything with `sudo` until you answer the question "Install this file at ... with sudo? \[y/N]". Your answers:

- `y`: setup runs the commands. `sudo` itself then asks for your password at the terminal if it needs it. Enter it there; setup never sees it. If the password is wrong or a command fails, setup stops, says which command failed, removes its temporary copy, leaves any old list in place and prints the command to continue. When the file is in place, setup reads it back and compares it with the plan before it changes anything else.
- `n` (or anything else): nothing is written, and setup stops with the command to continue. The commands you saw above stay on the screen. If you prefer, run them yourself as root, one at a time, in that order, and compare the digest the `sha256sum` command prints with the digest setup showed. Stop if they differ. Then continue with the command setup printed; it reads the file back and goes on if it matches.
- When there is no `sudo` on the machine, setup does not ask. It prints the same commands without `sudo` for you to run as root, for example from `su -`, waits for you to press Enter, and then reads the file back.

The file is the only one outside the worker's own folders that setup writes. Setup never replaces a list it did not write. Listing a service does not allow restarts; that is a separate switch and declaration, off by default.

The worker as a user service, and lingering. Setup then shows the unit it would write, `~/.config/systemd/user/forgecommand-worker-MACHINE_ID.service` (or under `$XDG_CONFIG_HOME`), with its exact text and digest. The name carries the machine ID, so it never meets a system unit of another name. Setup asks "Install this unit at ...? \[y/N]" before it writes anything. This needs no root. A different file already there is shown next to the new text and left alone. After a yes it checks lingering with `loginctl show-user` and asks whether to turn on lingering for that account (the command is `loginctl enable-linger USER`) when it is off. What the answers mean:

- `y`: every user service of that account, not only the worker, starts at boot and keeps running after you log out. It changes only that account's setting, and it may ask for your password.
- `n`: nothing changes. The worker runs while you stay logged in, stops when you log out, and does not start at boot. Setup then says so plainly. This is fine if you stay logged in, or if you run the worker another way. You can turn it on later with `loginctl enable-linger USER`.

Setup then runs `systemctl --user daemon-reload` and `systemctl --user enable --now`, and waits a few seconds for `systemctl --user is-active` to say `active`. If the service is not active, or the account has no user service manager (for example after `su` or `sudo -u` instead of a real login), setup exits 1. It prints what to run by hand, `journalctl --user -u` for the cause and the resume command. `forgecommand-worker setup --resume` continues at this step. The unit's sha256 is recorded in the setup progress record. When everything is done, setup prints "Setup of this model host is done."

The commands here were written against the code and fake runners. They have not yet been run with a real `sudo` or `systemctl` on a real machine, so read each prompt before you answer.

On A and B: the service report and the check.

On the controller's machine, in order:

1. The wizard waits up to 15 minutes for B's worker to report. Only a report that arrived after the grant counts. An older report is ignored, and the wizard says so once and waits for the next.
2. If the report names one service for the endpoint, the wizard uses that name. If it names none, wait. If it names more than one, or a name it cannot use, the wizard stops and tells you. If 15 minutes pass, it names what to check on B and you choose retry.
3. Once that report is in, the wizard offers to move the endpoint to the machine's secure front: "Use the machine's secure front (recommended)?" The machine's secure front certificate is recorded only after the machine reports following its grant.
4. The wizard asks for the front's address and port as `ADDRESS:PORT`, a literal IP address and port such as `10.42.0.10:8443`. An IPv6 address goes in brackets, and a host name is not accepted. The controller cannot read the address from the machine's report, and the wizard never guesses it.
5. The wizard shows the plan of `forgecommand setup endpoint tls ENDPOINT --machine MACHINE_ID --front ADDRESS:PORT` and, after your yes, applies it. The endpoint's address then becomes the front, and the later checks use that address.
6. If you say no, or the machine has not reported a front yet (the command refuses with `FRONT_MISSING` or `FRONT_GRANT`), the endpoint keeps its pinned https or plain http address as it is and setup goes on. The wizard names the command to run later: `forgecommand setup endpoint tls ENDPOINT --machine MACHINE_ID --front ADDRESS:PORT --plan` (see [Use a model host's secure front](administer-from-the-cli.md#use-a-model-hosts-secure-front-and-set-its-client-certificate)). Any other refusal is shown with its own next step and does not stop setup either. An endpoint that already uses the front is left alone.
7. The first time an endpoint is moved to a front, the front has no certificate until the machine reports again after the controller has reloaded its configuration. The wizard then waits up to about 5 minutes (trying about every 15 seconds). If the controller still cannot reach the server, the wizard says the endpoint is switched and the machine must report once more, and you choose retry. If the front address you gave was wrong, it names the command to run again with the right one.
8. The wizard checks that the controller itself reaches the server and that it serves the model the configuration names. If that fails, fix the server's address on the other machine, then choose retry.
9. The wizard shows the plan to record the machine and service as the endpoint's telemetry source and, after a second yes, runs qualification. You do not name the service or the machine again by hand.

On the other machine, in the same stretch:

1. The worker reports about once a minute. It should be running as the user service, which is the first thing to check if the 15 minutes pass.
2. `forgecommand-worker front` shows the front's address. It is the address in the model host's worker configuration.
3. After the controller switches the endpoint to the front, the machine must report once more. The controller reloads its configuration by itself and needs no restart.
4. If the controller's check fails, the cause is usually an address that B can reach but A cannot, or a server that listens only on `127.0.0.1`.

To end a grant at once, an administrator runs this on A (it needs an interactive terminal, like the grant itself):

```bash
forgecommand machine telemetry-revoke --machine-id "<machine-id>" --actor "<your-name>" --reason "<reason>"
```

Every grant and revoke is audited. To undo a model host's setup, see "Remove a model host's worker" in the [install guide](install.md#remove-forgecommand). Its `reset` command prints some `rm` lines for you to read and run yourself; reset never runs them.

What qualification needs from B's reports. B's worker sends a report every 60 seconds.

- Before the first test case, qualification needs a report from B received at most 90 seconds before the run. If the last one is older, it waits up to 150 seconds. If there is none, the run is refused with `RESTART_TELEMETRY_UNKNOWN` before any case, and the message names what is missing: no grant, not reporting, the service not listed, or a worker too old to send restarts.
- After the last case, it waits up to 150 seconds for a newer report. If there is none, those measures "could not be measured", and the check does not pass.
- The measured window is wider than the run, so extra events count against the server.
- A reboot of B between the two reports counts as a restart.
- Memory is judged from the model server's own numbers: its swap use and its out-of-memory kills, read from the service's control group. B's machine-wide numbers are shown as context only, so other work on B does not fail the check.
- If B's worker cannot read the service's own numbers (an older worker, a machine without cgroup v2, or a service that runs its model in a container), the machine-wide numbers judge instead. The result says: "this worker cannot read the model server's own memory; upgrade the worker for a per-service check". On a worker that setup started as a user service, `forgecommand-worker upgrade` moves it to the release you run it from (it shows a plan, then asks once; see [Upgrade later](install.md#upgrade-later)). The same applies to a model server on the controller's own machine.
- B reports its own numbers. This catches real restarts and memory kills. It does not catch a machine that lies about them.

### The same step by hand

The qualification step can be done by hand. First record the machine and service for the endpoint. The plan changes nothing and contacts nothing; the confirm writes the machine and service into `controller.json`, and grants nothing:

```bash
forgecommand setup endpoint telemetry model-server-1 --machine "<machine-id>" --service "<service-name>" --plan
forgecommand setup endpoint telemetry model-server-1 --machine "<machine-id>" --service "<service-name>" --confirm "<digest>"
```

The plan exits with code 4 by design (confirmation required). Run the same command with `--confirm <digest>`, using the 64-character digest the plan printed. The confirm is refused if the file or an input changed since the plan. Then run qualification with the telemetry flags, which cannot be combined with `--service-unit`:

```bash
forgecommand qualification run --endpoint model-server-1 --fleet-id "<fleet-id>" --telemetry-machine "<machine-id>" --machine-service "<service-name>" --actor "<your-name>" --reason "<reason>"
```

To see each declared server and its `model_identity`:

```bash
forgecommand setup endpoint list
```

To retire a server you no longer use (for example one an earlier setup attempt left behind), plan first and then confirm with the digest the plan printed. The wizard offers this for each declared server on a reinstall, and on an Upgrade when you choose change at the model server step, and keeps every server unless you say yes:

```bash
forgecommand setup endpoint remove local-model-2 --plan
forgecommand setup endpoint remove local-model-2 --confirm "<digest>"
```

Retiring marks the entry `"retired": true` in `controller.json`; it does not delete it. Records that already name the server (qualification, holds, reviews, earlier Fleet versions) still resolve to it, nothing chooses or contacts it anymore, and its id cannot be added again. The plan shows the entry, the one key that changes, what was checked, and the finished records that are kept. Retiring is refused, with the reason and the next step, only while the server is the primary one, the only server for a job role, named in `qualification_service_units` or another setting, or used by live work. Live work means an unfinished requalification job, an attempt or run still going, a telemetry grant still in force, the current Fleet or the current settings. If the database exists but cannot be read, or holds a record this command cannot classify, it is refused too. `forgecommand setup endpoint list` shows retired servers separately. There is no command yet to bring a retired server back. The network policy is not changed: the plan says whether an address entry stays, and an administrator can remove it at the workstation if no other server uses it (there is no guided setting for this yet).

Retiring a server on another machine leaves its address in the network policy (and its TLS pin, if any). Once no server that is not retired uses that address, remove it with `forgecommand setup endpoint network --remove-target ADDRESS --plan`, then the same command with `--confirm "<digest>"` in place of `--plan`. The command `forgecommand setup endpoint network --show` lists each address and the servers that use it. The retire plan says whether the address is still used and prints this command when it is not.


You can look at the result yourself:

```bash
forgecommand fleet list
forgecommand qualification list
```

What each qualification case checks, what its failure lines mean and what to do are in [Fleet qualification](fleet-qualification.md). How long qualification takes. Qualification waits for the model server at four points, and each wait has a time limit that belongs to the Fleet. A newly drafted Fleet version gets 240 seconds for the short test request, 360 for the question case, 480 for each job case, and 1800 for each agent case. A Fleet version stored without limits, and a Fleet with the local assistant, keeps the earlier 120, 180, 240 and 900 seconds. A run has a job case for each job role and an agent case for each agent role, so its whole length can be longer than any one limit. Each limit covers the whole case, so a case that asks the model server more than once shares that one limit across its requests. After the first short request the run prints one plain line. The line says what that request took (and the output tokens per second, only when the server reported them), how long the remaining cases are expected to take, and that each case stops at its own time limit. It is information only: it never changes a limit or a result, and it is left out when the request could not be timed.

A slower model server may need longer limits. To raise them for the active Fleet, open Admin, Models and tools, and choose Change time limits on the Case time limits card. It creates the next Fleet version with the new limits and makes it active at once, and every recorded pass still counts. From the command line: a limit is fixed for a Fleet version, so changing one means drafting the next Fleet version, then importing it, qualifying it and activating it. Draft it with the four flags `--completion-seconds`, `--answer-case-seconds`, `--job-case-seconds` and `--worker-case-seconds` (each a whole number of seconds from 10 to 86400, which is 24 hours; a flag you leave out keeps the drafted default above). The new Fleet needs a free id, which `fleet check-id` suggests:

```bash
forgecommand fleet check-id "<fleet-id>"
forgecommand fleet draft --fleet-id "<fleet-id>" --deployment-profile-id "<profile-id>" --endpoint model-server-1 --worker-case-seconds 1800 > fleet.json
forgecommand fleet import --manifest fleet.json --actor "<your-name>" --reason "<reason>"
```

Then run `forgecommand qualification run` for the new Fleet id as shown above, and activate it after your yes. A qualification that ran under other limits does not count for the new version. When a wait runs out, the run's message names the limit that was reached and the flag to raise. The wizard itself drafts a Fleet with the defaults.

### More model servers (Advanced, optional)

After the first model server, the Advanced step asks whether to declare more. The default is no, and then today's flow is unchanged. Answer yes only when you want a second or third server to serve this controller.

For each extra server the wizard asks for:

- a short name, unique in this setup (letters, digits, dots and dashes);
- the server's address, under the same rules as the first server;
- the three limits: the context window, the output limit and the developer role (at a terminal `setup endpoint add` asks for the first two when you leave them out and tests the developer role, asking only when the test cannot decide; a script must give all three or it stops with `SETUP_ENDPOINT_LIMITS_MISSING` and changes nothing);
- the tier, the max risk and the slots, with `--tier basic|standard|advanced`, `--max-risk LOW|MEDIUM|HIGH|CRITICAL` and `--slots N` (defaults basic, LOW and 1);
- its worker roles, asked the same way as for the first server;
- its jobs. Implementation is always included. Choose any of `planner`, `reviewer`, `approval_recommender` and `answerer` as well;
- the served model's ID and the connection's ID.

Each extra server needs its own yes for its endpoint and for its connection. The connection is added by the `models add` command, which asks its own y/N at a terminal and never takes a yes from a file. So with an answers file the wizard stops at the first connection it must add; run `forgecommand setup wizard --resume` at a terminal, answer that y/N for each server, and the wizard carries on.

Only plain `http://` is accepted for an extra server, and only on this machine or a private network address. An `https://` address is refused before anything is changed: the Fleet is written with one encryption setting for all its servers, and its qualification connects over plain HTTP, so an https server would fail it. Give the server's `http://` address on your own network.

You can declare at most 3 extra servers in one run. Each one takes twelve answers, and a step takes at most 40 answers from an answers file.

If you run the step again with the same facts for a server, that server counts as done. If a fact differs, the wizard refuses that server and changes nothing.

All servers are named in one Fleet. Each server is then qualified in turn, and each asks its own keyed questions: which service unit runs it, which system service, and which machine reports its telemetry. Two servers on one enrolled machine are refused. For a server on another machine, `have_code@MACHINE` is answered at the terminal only.

The model-jobs step offers each server's connection for the job lists that server declares, one job at a time, as described under [The jobs](#the-jobs). A list holds at most five connections. This step is terminal-only, because `jobs assign` asks y/N. The last screen names any job that no model serves. A missing implementation job means setup is not complete. The other jobs are only reported.

The host address for the worker listener is one answer per run, however many servers you declare.

To add a server after setup is complete, see [Add a model server after setup](model-server-changes.md#add-a-model-server-after-setup). In an answers file, the yes for a new Fleet is the key `add_server_new_fleet`.

### A cloud model for planning and review (optional)

The fifth step asks "Also use a cloud model for planning and review?" with one numbered choice, and the default is 1. The jobs are planning, review, approval advice and answering questions.

1. No, local models only. The step says that nothing here is needed for a local-only setup, and the wizard moves on.
2. An agent program you are signed in to (the wizard lists the kinds it can run). It needs no key: it runs with the account the program is already signed in with. See "An agent program" below.
3. A cloud provider's model API, paid with an API key (the providers the wizard lists). See "A cloud provider's model API" below.

Either cloud choice is a cloud route, so it is used only while cloud connections are on. In an answers file the choice is the key `cloud_model` under `cloud-on`, with the value `none`, `agent` or `api`; a file that still says `"hosted": true` there means `api`. Each choice's later steps read only their own answers (listed below), and consents are never taken from a file except as described under "Run it without prompts".

At the first question of each later step of a cloud choice, type `none` to leave that choice: the step changes nothing and the other steps of the choice pass. Ctrl-C stops the wizard as it always does.

An agent program:

The wizard works through these steps in order. A step that is already done counts as done.

1. Cloud connections on, the same step as below, with its own y at a terminal. It is refused while the air-gapped lock is on.
2. The connection. First the wizard looks for connections you already have to an agent program. It says that the jobs a connection does are chosen in the next step, "The agent program is qualified and used for the jobs you choose". It shows each one: "Found: NAME, KIND, model MODEL, effort EFFORT, used by JOBS." Then it asks "Keep it, change its model or effort, or add another connection?" (keep is the default). Keep uses it as it is. Change sets its label, model or effort with `forgecommand models edit`, which asks its own y/N (or choose nothing to leave it). Add goes on to a new connection, and only then is one added. When a connection is used by no job list, remove is offered too: it runs `forgecommand models remove`, which asks its own y/N. A connection a job list uses is not offered for removal, and the wizard says which lists use it; take it out of them first with `forgecommand jobs assign` or on the Admin page. For a new one, you choose the kind of program from the list (the kinds the Admin page offers for these jobs; the wizard reads them from the same table) and name the connection. You then give the program's full path (the wizard offers the program it finds on the PATH), the model, and the reasoning effort the kind offers. The wizard adds the connection with `forgecommand models add`, which asks its own y/N, and checks that `forgecommand models test` passes. Answers: `agent_kind`, `connection_id`, `executable`, `model`, `effort`, and under `assistant-connection` the key `confirm_connection` (the exact id).
3. The jobs. You choose which jobs use it; none is the default. For each chosen job the wizard runs `forgecommand jobs qualify`, a short test that uses the account the program is signed in with and sends no repository data, and then `forgecommand jobs assign`. The planner test may ask up to two clarifying questions; each is answered once, and the planner must then give the plan. You choose whether the program goes first in each list (tried before your local model) or after the entries already there; the wizard says which. Before it assigns, it reads each list: an entry that cannot be used now is shown with its reason, "In the JOB list, 'NAME' cannot be used: REASON.". What happens next depends on whether anything can make it usable. A local model whose only fault is a Fleet qualification recorded by another build of ForgeCommand (usual after an upgrade) is kept without a question. That holds when the Fleet steps later in the same run qualify it again (at a terminal, with the model server in the active Fleet). The new connection is qualified now and joins that list at the job lists step after those steps, with its own y/N. Until then the list is unchanged. An entry nothing in the run can fix (it is no connection anymore, its model server is retired, or it is a cloud connection whose model or tool changed) is dropped unless you say no. For any other entry the wizard asks "Drop 'NAME' from the JOB list?" and keeps it unless you say yes (in an answers file, `drop_JOB_NAME`). A list is saved only when every entry in it can be used, so keeping such an entry leaves that list as it is and the job is reported as not done. Every chosen job is tried, and each gets one line: "JOB: done: 'NAME' is first in the list, then OTHERS." or "JOB: not done:" with the reason. The jobs that pass are kept. Each command asks its own y/N. Answers: `jobs`, `position` (`first` or `after`).

No repository may use a cloud connection until you grant it, which the wizard never does: grant one on the Admin page or with `forgecommand repo cloud grant`.

A cloud provider's model API:

When you choose 3, the wizard works through these steps in order. A step that is already done counts as done.

1. Cloud connections on. Turns cloud connections on, and only with your y at a terminal. It is refused while the air-gapped lock is on; removing that lock is your own decision. Turning cloud connections on lets ForgeCommand send code and prompts to the cloud model's host, for the repositories you later allow. Every repository stays off until you grant it.
2. The stored key. The key is typed only at the hidden prompt of `forgecommand secrets add`. It is stored encrypted and bound to the address's host. The key never appears in the wizard record or in the answers.
3. The connection. You choose the kind of API by its plain name. The address is prefilled from that kind; the wizard does not ask for it when the kind has one fixed address. The key's host is taken from the address. The wizard then adds the connection with `forgecommand models add`, which asks its own y/N, and checks that the connection's test passes.
4. The jobs. You choose which jobs should use the connection; none is the default. For each chosen job the wizard runs `forgecommand jobs qualify` and then `forgecommand jobs assign`, which puts the connection first and keeps the other connections after it. Entries that cannot be used are shown and kept or dropped as for an agent program above, every chosen job is tried, and each gets one line, as for an agent program above. If a job's list already holds five connections, the step is refused before anything runs. Each command asks its own y/N and names the host.

The key and each y/N are answered at a terminal; an answers file cannot give them, except that `confirm_connection` (the exact id of the hosted connection) confirms adding the connection itself, as described under "Run it without prompts". Qualifying a job for it is still confirmed at a terminal. The same steps are available on the Admin page: see [Connect an assistant](#a-cloud-model-for-planning-and-review-optional).

### Activation

Activation records that the Fleet may take work. It needs a person at a terminal: the wizard never activates from an answers file. The qualification step before it does not print the `fleet confirm-activation` and `fleet activate` commands that the same run prints at a plain terminal, because this step does the activation. It says in one line that the next step activates the Fleet, and keeps the activation plan path and the evidence path. The wizard shows what will be activated, which is the Fleet, its exact version, the network (for example "this computer only (loopback), not encrypted, sign-in: local administrator"), and each model server with its roles, and lists the confirmations you are giving. Type the whole word yes to go on. Anything else stops.

When setup just made a new Fleet and an older one is still active, this step says so: the new Fleet is qualified but not active yet, and it names the active Fleet. The line "This step was done when you stopped, but now ..." appears only when you resumed an earlier run and this step is no longer done.

A server on another machine reached over plain HTTP adds the confirmation `LAN_HTTP_DATA_BOUNDARY`, which means that data crosses the network unencrypted. A server reached over verified HTTPS does not need it. Each confirmation is valid for one hour and is used once.

Activating starts no work and does not pause or resume the controller. The wizard says what the pause and drain switches show at that moment. A new controller is not paused. If someone paused it, resume it yourself with `forgecommand resume`; [Read status](read-status.md#the-safety-bar) shows the safety bar and its switches.

### The agent tool

After activation, the wizard checks the agent tool. If the tool named in your configuration is one that has not been qualified, it is a candidate: available, but never used to run work. The wizard then offers to run `forgecommand agent-tool qualify`. The default is no. Qualifying checks every model with the candidate. It pauses new work while it runs, takes several minutes (each test request stops at its time limit; the run states its estimate after the first request), and does not activate anything.

Before it asks, the wizard checks each local model server whose telemetry source names a service unit but no container. If that unit only starts a container client (a foreground `docker run`), a qualification would run every case and then fail the health rule. The wizard therefore first shows the plan for `forgecommand setup endpoint telemetry ENDPOINT_ID --local` and asks you to confirm it. `forgecommand agent-tool qualify` and `forgecommand doctor` make the same check and name that command; `agent-tool qualify` refuses before running any case and writes nothing.

If you decline, the step finishes: nothing is run and the Fleet keeps its qualified tool. If you accept and every model passes, the candidate is still not switched. A person activates it, at a terminal with `forgecommand agent-tool activate JOB_ID` or on the dashboard (Admin, Fleet requalification, 'Activate'); until then the active Fleet and its agent tool are unchanged. After activating, run `forgecommand resume` and `forgecommand workers resume` if dispatch or workers were paused. If no candidate exists, the step says so and finishes. See [Qualify, activate and roll back the agent tool](agent-tool.md#a-person-activates).

### The jobs

Last, the wizard offers a local model connection for each job its server declared a role for. Only local model connections of declared model servers are offered, not agent programs or retired servers. With one, the wizard does not ask which. With several, it asks "Which local model connection should be added to the job lists?". The default is one on a model server in the active Fleet (the primary server first if it is among them), or the primary server's connection if there is no active Fleet or the wizard cannot read it.

At a terminal the wizard first says how many jobs it will ask about. Each job then has a heading, "Job 1 of 3: Planner", followed by the list as it is now (each connection and what kind it is), the connection to place, and a numbered question:

1. Leave the connection out. This is the default, and the list stays as it is.
2. Add it as the fallback, after the current entries.
3. Use only this connection. The other entries are removed.
4. Put it first, then the current entries.

Each choice says what the list will become. You see only the choices that apply, so the numbers can differ. For an empty list, and for a list that already holds five connections (the most it can hold), the choices are to leave the connection out or to use only it. When you pick a change, the wizard prints a "Yes:" line with the new list and a "No:" line with the list you would keep. It then runs `jobs assign`, which shows the list now and after on separate lines ("Now:" and "After:") and asks y/N.

Leaving a job out, or answering no to that question, settles the job. The step can finish, it says which jobs the connection was left out of, and `--resume` does not ask about them again. To change this later, use `forgecommand jobs assign`. A command that fails leaves the step not done. When `jobs assign` is done, it gives the end of the qualification in the local time of the machine, with the time zone.

A cloud connection that had to wait for the Fleet steps (see [A cloud model for planning and review](#a-cloud-model-for-planning-and-review-optional)) joins its list here, under the same kind of heading with "Yes:" and "No:" lines. You have already chosen where it goes, so there is no numbered question, and answering no leaves the step unfinished.

With an answers file, or without a terminal, each job gets only its heading. The connection is added at the end of each list, entries already there stay, and a list that already holds five connections is refused.

A local model is used for a job only after it is qualified for that job in the active Fleet, which is why this step comes after activation. If your server was declared for implementation only, it does Fleet work but none of the controller's own jobs, so there is nothing to assign here, and the step says so. A job with no connection falls back to a person.

The job names are `planner`, `reviewer`, `approval_recommender` and `answerer`. The server role for the last one is called `answer`. See the lists with:

```bash
forgecommand jobs show
```

## When setup is complete

At the end the wizard reads the controller once, fresh. Setup is complete only when that read shows both of these:

- a Fleet is active, on its newest imported version;
- every role of its model servers has a current, passing, unexpired qualification for exactly that version.

It does not rely on an exit code, on the wizard's own record, or on an earlier step saying done. The screen then says Complete, and the exit status is 0.

Complete does not start any work, and the wizard never resumes a paused controller or drained workers. Under Complete the final screen reads the pause and drain switches. It prints the command for each one that is on (`forgecommand resume`, `forgecommand workers resume`), or says that there is nothing to resume. The commands use the form that works where setup ran: the launcher on the machine, `docker compose exec` for the container install. If it cannot read them, and on the host side of a Kubernetes install (in the `kubectl exec` form), it prints both commands to use if either is on. It also prints the dashboard address. The address is the one the browser listener was set up for. If the listener is not running, the screen says so, says whether that is expected (it is, unless your answers file asked for a `dashboard_port`), and sends you to `forgecommand doctor`, which shows the listener's state and what to run. If it runs but nobody can sign in yet, the screen says that too. For the Kubernetes install it names the port-forward from [Open the dashboard](install-kubernetes.md#8-open-the-dashboard). The same lines are printed again after the wizard leaves the full-screen view.

When it says Not complete, it also says what is left, for example that a qualification has expired, that a newer version of the Fleet is imported but not active, or that no Fleet is active. Fix that, then run:

```bash
forgecommand setup wizard --resume
```

The same facts are available directly:

```bash
forgecommand fleet list
forgecommand qualification list
```

Qualifications expire, so a setup that was complete can become not complete later. Resuming checks again and asks for a new qualification when it is needed.

When the screen says Complete, `forgecommand status` shows `Paused: no` and `Workers draining: no`: a new controller is not paused, and it takes work because a Fleet is active. To sign in and open the Work page, go on with [Open the dashboard and sign in for the first time](install.md#open-the-dashboard-and-sign-in-for-the-first-time).

If a task waits because no model server has its role, see [Add a role to a model server](model-server-changes.md#add-a-role-to-a-model-server).

## Attachments and pictures

The wizard asks nothing about reading attachments. PDF and `.docx` text depends on programs and the sandbox on the machine, and a local model reads pictures only after its server has the role `vision` and picture input on, which the wizard does not set. Use `forgecommand setup endpoint add-roles` and `forgecommand setup endpoint pictures` afterward. The steps are in the guide for your install: [on a host](install.md#read-attachments-and-pictures), [in a container](install-container.md#read-attachments-and-pictures) or [on Kubernetes](install-kubernetes.md#read-attachments-and-pictures). [The capability registry](../capabilities-deployment.md) says how to read what this deployment can do.

## Run it without prompts

For a repeatable setup you can give the wizard an answers file:

```bash
forgecommand setup wizard --answers answers.json
```

The file is JSON with a schema version, optional `confirmations` and optional `inputs`. Inputs are listed under the name of the step that reads them. A confirmation is a step name set to exactly `true`.

```json
{
  "schema_version": "1.0",
  "confirmations": {"model-server": true},
  "inputs": {
    "agent-program": {"agent_program": "example-agent"},
    "model-server": {
      "endpoint_id": "model-server-1",
      "server_jobs": false,
      "context_capacity": 65536,
      "output_limit": 8192,
      "developer_role": "yes",
      "server": "http://10.0.0.20:8000/v1",
      "plain_http_statement": "I accept unencrypted traffic to this server on my own network"
    }
  }
}
```

Extra model servers (see "More model servers" above) are declared under the `more-servers` step. Server number N starts at 2 and takes these keys: `endpoint_id_N` (the short name), `server_N` (the address), `context_capacity_N`, `output_limit_N`, `developer_role_N`, `max_risk_N`, `slots_N`, `capability_tier_N`, `jobs_N` (a comma-separated list such as `planner, reviewer`), and, when needed, `accepted_address_N`, `plain_http_statement_N`, `served_model_id_N` and `connection_id_N`. `count` says how many extra servers to declare (0 for none). Under `more-servers` each extra server also takes `confirm_endpoint@ID` (exactly `true`) and `confirm_connection@ID`, which confirms adding the server's connection only by naming its exact connection id, as `confirm_connection` does for the first server. The id is the server's short name, or `connection_id_N` when the file gives one. `true` is refused and nothing is changed. When several servers are declared, the `qualification` step reads its answers keyed by each server's short name, the first server included. For a server on this machine they are `confirm_qualification@ID`, `service_unit@ID` and `system_service@ID` (`true` when the unit is a system service, `false` for a user service). For a server on another enrolled machine they are `telemetry_machine@ID` and `confirm_telemetry@ID`. An answer without `@ID` is not read in that case. For a server on another enrolled machine, `use_secure_front` (`use_secure_front@ID` when several servers run) must be exactly `true` to move the endpoint to the machine's secure front and `false` to keep its address. A run from an answers file without the key does not switch, says so, and names the command to run later. It is its own yes, so it needs no `confirm_` key. With `true`, also give `front` (`front@ID` when several servers run) as `ADDRESS:PORT`; the wizard checks its shape before the command runs, and the command checks it against what the controller recorded. `add_server_new_fleet` goes under `more-servers` and `new_fleet_id` under `fleet-import`. Each keyed confirmation must be exactly `true`. A step takes at most 40 answers from the file, so a file with many servers can reach that cap; the wizard then refuses it and names the number.

```json
{
  "schema_version": "1.0",
  "inputs": {
    "more-servers": {
      "count": 1,
      "endpoint_id_2": "model-server-2",
      "server_2": "http://10.0.0.12:8000/v1",
      "context_capacity_2": 65536,
      "output_limit_2": 8192,
      "developer_role_2": "no",
      "jobs_2": "planner, reviewer",
      "served_model_id_2": "example-model",
      "plain_http_statement_2": "I accept unencrypted traffic to this server on my own network",
      "confirm_endpoint@model-server-2": true,
      "confirm_connection@model-server-2": "model-server-2"
    },
    "qualification": {
      "service_unit@model-server-1": "model-server-1.service",
      "system_service@model-server-1": false,
      "confirm_qualification@model-server-1": true,
      "service_unit@model-server-2": "model-server-2.service",
      "system_service@model-server-2": false,
      "confirm_qualification@model-server-2": true
    }
  }
}
```

The rules for the file:

- The file must not be writable by other users, must not be a link, and must be small (64 KB at most). Otherwise it is refused. If it is, run `chmod 600 answers.json`.
- `existing_install` (top level, beside `confirmations`) says what to do when an earlier install is found: `repair`, `upgrade` or `exit`. Without it, such a run exits.
- Every confirmation must be exactly `true`. A step with no `true` stops and waits for you. A text such as "yes" is refused.
- A key or secret never goes in the file. A name that looks like a secret (for example one containing "key" or "token") is refused, except a name ending in `_name`, which can only name a key that is already stored. The wizard cannot store a new key from a file.
- Give a server as its IP address. If you give a name instead, the file must also say which address you accept, as `accepted_address` under `model-server`, and it must be one the name points to.
- An answer the file leaves out is never guessed: the step stops. The exceptions are a yes/no question such as `server_jobs`, which uses its default (no), and the worker roles of a server.
- `worker_roles` under `model-server`, and `worker_roles_2` (and so on) under `more-servers`, name the worker roles a new server takes, separated by commas: `test`, `documentation`, `refactor` and `verification`, with `implementation` always included. Left out, a new server takes all of them, and a server that is already declared keeps the roles it has. `bounded_repair` is refused unless the server's tier is `advanced` (the tier defaults to `basic`).
- A step name the wizard does not know is refused.
- `model-server` also reads `context_capacity`, `output_limit` and `developer_role`, the three limits asked for above. `context_capacity` and `output_limit` have no default, so a file that leaves one out stops. A file that leaves `developer_role` out has the server tested; if the test cannot decide, the file stops and names the key. An explicit `developer_role` is used as given and the server is not tested (`setup endpoint add` in a script behaves the same: without all three it stops with `SETUP_ENDPOINT_LIMITS_MISSING` and changes nothing).
- `model-server` also reads `max_risk` (default `LOW`), `slots` (default `1`) and `capability_tier` (default `basic`), and `more-servers` reads `max_risk_2`, `slots_2` and `capability_tier_2` (and so on). A value that is not one of the allowed words, or a slots count that is not a whole number from 1 up, stops the run and changes nothing. The names are `output_limit`, not `max_output_tokens`, because a name containing "token" is refused.

A model server reached over `https://` on another machine must have its certificate pinned, so the model-server step also reads these answers (the step asks the same questions at a terminal). `tls_trust` says how to trust the server: `fingerprint`, `pem`, `ca-pem` or `discover`, or the numbers 1 to 4 in that order. It defaults to `fingerprint`. Then give the answer that way needs:

| Key | Needed when | What it is |
|---|---|---|
| `tls_trust` | optional | `fingerprint` (1, the default), `pem` (2), `ca-pem` (3) or `discover` (4). Anything else stops the step and changes nothing. |
| `tls_fingerprint` | `tls_trust` is `fingerprint` | The server's SHA-256 fingerprint, 64 hex characters (colons are fine), read on the server's own console. No default. |
| `tls_pem_file` | `tls_trust` is `pem` | The path of a file with the server's certificate (PEM), copied from the server. |
| `tls_ca_pem_file` | `tls_trust` is `ca-pem` | The path of a file with the certificate authority (PEM) that issued the server's certificate. |
| `tls_first_use` | `tls_trust` is `discover` | Must be `true` to accept that the first connection is unverified. Without it the step stops and plans nothing. Prefer `fingerprint`. |

```json
"model-server": {"endpoint_id": "model-server-1", "server": "https://192.0.2.10:8443/v1", "tls_trust": "fingerprint", "tls_fingerprint": "REPLACE-WITH-THE-64-HEX-CHARACTER-FINGERPRINT"}
```

To renew or replace a certificate later, see [Certificates](../operations/certificates.md) or run `forgecommand certificates --help`.

In a container install, two more answers are often needed. `create_agent_config_folder` (under `configure`, exactly `true`) lets the wizard create the agent tool's empty configuration folder that the container's seeded configuration names, and write a missing execution policy; without it the step stops with "Needs you". `accepted_address` (under `model-server`) is needed when the server is given by name, as the Docker host's name is from a container (`host.docker.internal`, see [A model host on another machine](install-container.md#a-model-host-on-another-machine)): the one address that name points to which you accept. In a container the file also stops at the model connection step unless it gives `confirm_connection` with the connection's exact id (see above); otherwise finish with `--resume`. To get the file into a container whose root filesystem is read-only, and for the commands, see [Run the setup without prompts](install-container.md#run-the-setup-without-prompts) in the container install guide.

The configure, repository and service steps also read answers of their own. Install and configure reads `omp_executable` (a full path, with no default from a file) and needs `apply_setup` set to exactly `true`. It also accepts `omp_configuration_root`, a full path, if you want a folder other than the one ForgeCommand creates; a folder that does not exist is created only inside your home folder, and only when `create_configuration_folder` is exactly `true`. The service repair (`repair_service`) carries the recorded listeners over only when `carry_recorded_listeners` is exactly `true`; without the key it leaves them off. The repository step reads `repository_path` (a full path) and `repository_visibility` (`public`, `private` or `internal`) and needs `register_repository` set to exactly `true`. The service step needs `start_service` set to exactly `true`. Without that `true` the step stops and waits for you, and nothing is written or started.

```json
{
  "schema_version": "1.0",
  "inputs": {
    "configure": {"omp_executable": "/usr/local/bin/example-agent", "apply_setup": true},
    "repository": {"repository_path": "/home/example/project", "repository_visibility": "private", "register_repository": true},
    "service": {"start_service": true}
  }
}
```

An answers file stops before activation, on purpose. Activation, turning cloud connections on, and storing a key are never done from a file. A command that asks y/N itself is not answered with a bare yes either; the two exceptions are below.

Confirming a model connection and a job assignment from a file. The file confirms adding a model connection, and assigning it to its jobs, only by naming the exact connection id it confirms. A bare `true`, a different id or an empty text is refused with a message that names the id expected, and nothing is changed. Under `model-connection` (and under `hosted-connection` for a hosted API) the key is `confirm_connection`, one id as text. Under `model-jobs` the key is `confirm_assignment`, one id as text or a list of ids; it must name each connection the step is about to assign, and a connection the step is not assigning is refused. The commands then run with their own `--yes` and the reason "confirmed by answers file", which the settings history shows. At a terminal nothing changes: the command asks its own y/N.

```json
{
  "schema_version": "1.0",
  "inputs": {
    "model-connection": {"endpoint_id": "model-server-1", "connection_id": "model-server-1", "confirm_connection": "model-server-1"},
    "model-jobs": {"connection_id": "model-server-1", "confirm_assignment": ["model-server-1"]}
  }
}
```

Without these keys, on a new setup the run stops at the model connection step ("The server you just entered is a model connection that passes its test") and names the key and the id to give. The wizard exits with status 1. Steps before it, the prerequisites and declaring the model server, are done from the file. To finish by hand instead:

1. Add the connection yourself, and answer y at its prompt: `forgecommand models add model-server-1 --kind local-model --endpoint model-server-1`.
2. Continue at a terminal: `forgecommand setup wizard --resume`. It imports the Fleet, runs the qualification, activates (you type yes) and assigns the jobs, asking you each question.

Or run the file again after step 1, or with `confirm_connection` given. The Fleet import and the qualification then run from the file, if the file gives them a `true` confirmation and their inputs, and it stops at activation. The Fleet import reads `endpoint_id`, `fleet_id` and `deployment_profile_id`. The qualification reads those three and `service_unit`, and optionally `system_service`. After it stops, resume at a terminal as above to activate. A job is assigned to a local model only after the Fleet has qualified that connection for it, so `confirm_assignment` takes effect once the Fleet steps are done (or the connection is already qualified).

## Set up without the agent tool

On a machine that has no agent command-line tool yet, such as a headless pod or container, you can set up everything that does not need it. Add this to the answers file:

```json
{
  "schema_version": "1.0",
  "inputs": {
    "agent-program": {"skip_agent_program": true}
  }
}
```

The value must be exactly `true`, and the file must not also give `agent_program`; a file that does is refused. The wizard then does every step that does not need the agent tool. Each step that does need it (the agent program, the qualification, the activation and the agent tool check) prints a "Skipped" line and changes nothing, unless it is already Done. A prompt at a terminal never offers this choice. On a plain host install, outside a container or a Kubernetes pod, the wizard refuses the file before it runs any step, says so, and exits with status 1.

The run then ends with "Set up except the agent tool", never with Complete:

```text
Set up except the agent tool: every step that does not need the agent tool is done. Setup is not complete.
```

It lists the skipped steps and gives one next step: resume from a machine that has the program, or give `agent_program` in the file, leave `skip_agent_program` out, and run the resume command the wizard prints. The exit status is 3, so a script can tell this state from Complete (0) and from a stop (1).

## If something goes wrong

- The server did not answer. Start it, check the address and port, then choose retry. The wizard changes nothing until it can read the server's model list.
- An address was refused. Use this machine (`127.0.0.1`) or a private address, and write the IP address instead of a name.
- A statement is needed. Any plain `http://` address that is not this machine needs the plain HTTP statement; an `https://` address with a trust answer does not. See [A model server on another machine](#a-model-server-on-another-machine).
- A server already exists with different roles. Either choose a different short name, or change its roles with `forgecommand setup endpoint roles ENDPOINT_ID --role ROLE ... --plan` (the complete new set; then run it again with `--confirm DIGEST`) and run the wizard again. The active Fleet keeps its roles until a new Fleet version is drafted, imported and qualified.
- Qualification says the server is not on this machine. See [A model server on another machine](#a-model-server-on-another-machine).
- The input ended or the terminal closed. Nothing is undone. Run `forgecommand setup wizard --resume`.
