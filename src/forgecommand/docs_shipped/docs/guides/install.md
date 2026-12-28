# Install ForgeCommand

Install ForgeCommand for your own user with one command, then let the setup wizard configure it. To run it in a container instead, see [Install in a container](install-container.md); for a Kubernetes cluster, see [Install on Kubernetes](install-kubernetes.md).

## What you need

- A Linux machine, with a terminal you can type in. Run the installer as your own user, never as root.
- Python 3.12 or newer, with its venv module. The installer checks this first. If it is missing, the installer prints the command that installs it and stops before it writes anything.
- The `flock` program, from util-linux, which nearly every Linux system already has. The installer uses it so that only one install runs at a time.
- Git, and `bubblewrap` (the sandbox that runs checks). The wizard checks both later and tells you what is missing. On Ubuntu 24.04 or later `bubblewrap` also needs a one-time permission from an administrator; [Allow the check sandbox on Ubuntu](#allow-the-check-sandbox-on-ubuntu-2404-or-later) gives the exact steps.
- A Git checkout for ForgeCommand to work in. The wizard asks for it at its repository step. It needs at least one commit, and if it has a remote, the remote is named `origin` and the commit is pushed. A checkout without a remote is registered as local only, and publishing needs a remote. A test repository is fine for setup, and you can add more later with `forgecommand repo add`. If you have none, the two commands after this list make a minimal one.
- A user service manager (`systemd --user`), which is present in a normal login session. The wizard starts ForgeCommand's service with it.
- If the controller root (where ForgeCommand keeps its files) is a long path, the service's control socket goes in your user runtime directory instead of the root, and that directory exists only while the user is signed in. Run setup from a signed-in session of the user that will run the service, or run `loginctl enable-linger USER` once for that user. Otherwise setup refuses, says why, and writes nothing.
- An agent command-line tool, with its command name or full path. The wizard asks for it and reads its version itself. ForgeCommand runs work only with a tool that has been qualified, so the wizard qualifies it with your models ([what qualification checks](fleet-qualification.md)); [Qualify, activate and roll back the agent tool](agent-tool.md#qualify-a-candidate) explains how. Neither bundle includes the agent, so install it separately.
- A model server that is already running, on this machine or on another machine on your private network. A model server on this machine must be run by one systemd service (a system unit, or a unit of your own user). A server started in a terminal, with `docker run -d` or by Compose is refused at the model server step. Start it as a user service with `systemd-run --user --unit model-server -- /usr/local/bin/model-server --port 8000` (after `--` goes the line you start your server with), or let the wizard write a user service unit for it: the wizard shows the unit, asks, then writes it and starts it, and never replaces a unit it did not write. [A server on this machine runs as a service](setup-wizard.md#a-server-on-this-machine-runs-as-a-service) shows the unit.
- Controller state on a local disk. The controller root (`~/.local/state/forgecommand` unless you pass `--root PATH`) must be on a local ext4, XFS or Btrfs filesystem, and ForgeCommand checks before every command that changes its state that the filesystem gives reliable locking and atomic no-replace renaming. Btrfs is supported when that check passes on it. NFS, SMB and other network filesystems, tmpfs, and any filesystem not named here are refused, and there is no fallback. This rule is the same for this install as for the container and Kubernetes installs.
- For the source-tree install only, a network connection for pip. A bundle install needs none.
- A bundle, if the machine has no network. [Build an offline bundle](offline-bundle.md) says which bundle is for which install and how to build and verify it. To update the dependencies later with no network, see [Update dependencies on an air-gapped install](update-dependencies-offline.md).

To make a minimal test repository, run these in an empty folder of your choice:

```bash not-tested=needs-person
git init
git commit --allow-empty -m "First commit"
```

### Tested with

ForgeCommand was tested with these versions of the programs it depends on. Other versions may work but were not checked. After a system update, `forgecommand doctor --prerequisites` shows the Python, SQLite, Git and bubblewrap versions installed on this machine, so you can compare them with this list.

- Python 3.12 and SQLite 3.45
- Git 2.43
- bubblewrap 0.9
- Docker 29.10 with Docker Compose 5.7, for [the container install](install-container.md)
- Kubernetes 1.37 (a `kind` cluster, kind 0.33) and Helm 4.3, for [the Kubernetes install](install-kubernetes.md)

If Python 3.12 is missing, run the command for your system, then run the installer again. The installer never runs `sudo` itself. The first command is for Debian 13 or later and Ubuntu 24.04 or later:

```bash not-tested=needs-admin
sudo apt install python3 python3-venv
```

The second is for Fedora 40 or later:

```bash not-tested=needs-admin
sudo dnf install python3
```

## Allow the check sandbox on Ubuntu 24.04 or later

Ubuntu 24.04 and later stop unprivileged programs from creating user namespaces (`kernel.apparmor_restrict_unprivileged_userns` is `1`), and `bubblewrap` needs them. On such a machine the wizard stops at its sandbox prerequisite (step 3, "The check sandbox works") and says the check sandbox does not work. The `forgecommand` command does not exist yet at that point, so nothing on this page asks you to type it until the install is finished. Debian and Fedora normally need nothing here. The installer cannot do this for you because it never runs `sudo`; the four steps below take a minute.

Step 1 shows whether the machine restricts them. `1` means it does:

```bash not-tested=needs-person
sysctl kernel.apparmor_restrict_unprivileged_userns
```

Step 2 saves an AppArmor profile that lets only `/usr/bin/bwrap` create them, in the same form Ubuntu uses for its own `flatpak` profile. This is the profile text:

```text
abi <abi/4.0>,
include <tunables/global>
profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
  include if exists <local/bwrap>
}
```

Open the new file `/etc/apparmor.d/bwrap` with your administrator rights, paste the profile text into it, and save it:

```bash not-tested=needs-admin
sudoedit /etc/apparmor.d/bwrap
```

Step 3 loads the profile now (it is loaded again at every boot):

```bash not-tested=needs-admin
sudo apparmor_parser -r /etc/apparmor.d/bwrap
```

Step 4 checks the result by running the wizard's own check again. If the wizard is still open, choose R (retry). If you closed it, run `./install.sh` again from the same source folder: it reuses the environment it made and carries on at the sandbox step.

Once the install has finished, the same check is available as a command. The sandbox line should be healthy:

```bash not-tested=needs-person
forgecommand doctor --prerequisites
```

If you installed `bubblewrap` after this step, nothing needs repeating. To undo it, run `sudo apparmor_parser -R /etc/apparmor.d/bwrap`, then delete `/etc/apparmor.d/bwrap`.

## Install with one command

The installer checks Python, makes a private Python environment for this release, installs ForgeCommand into it, and then starts the setup wizard. Use the release bundle when the machine has no network. Otherwise use the source tree. [Build an offline bundle](offline-bundle.md) says which bundle is for which install. The `--kubernetes` form installs the Kubernetes setup instead of a controller: see [Install on Kubernetes](install-kubernetes.md#4-install-from-an-offline-bundle).

### From a release bundle, offline

To install from a release bundle without a network, give the bundle folder. A bundle holds `RELEASE`, `SHA256SUMS` and a `wheelhouse` folder. Only the install bundle works here; a container bundle is refused:

```bash not-tested=needs-release-bundle
./install.sh --bundle "<path-to-bundle>" --expected-sha256 "<digest>"
```

The digest is required. It is on the line `SHA256SUMS SHA-256: <digest>` that the build prints when it makes the bundle. Send it to whoever installs by a separate channel from the bundle, so that someone who can change the bundle cannot change the digest too. The installer refuses a bundle with no `--expected-sha256`, before it writes anything.

The installer then verifies the bundle. It refuses a bundle that has a changed file, a file the checksum list does not name, a missing file or a symbolic link, and it writes nothing in that case. A bundle that names the Python versions it serves is refused, before anything is created, on a machine whose Python is not one of them.

If you built the bundle yourself on the same machine, you can pass `--no-expected-sha256` in place of the digest. The installer then checks the bundle only against its own `SHA256SUMS`, which shows the files agree with each other and nothing about who made them.

[Build an offline bundle](offline-bundle.md#build-the-install-bundle) says how a bundle is built.

### From the source tree

From a copy of the ForgeCommand source, run the installer that sits at its top level:

```bash not-tested=changes-services
./install.sh
```

The installer uses the network through pip only, and it checks every package it installs. [How the installer chooses packages](#how-the-installer-chooses-packages) gives the details, including what to do when the package index cannot be reached.

The release folder is named after the source. When the copy is a git checkout, the name is `forgecommand-` and the first 7 characters of the commit id (a bundle uses the same form, from the commit it was built from). When the copy has no git history, the name is `forgecommand-<version>-<digest>`: the version and the first 12 characters of a digest of the source files. Running the installer again on the same source reuses the folder. If the folder exists but cannot be proven to be the same install, the installer says which check failed. It gives a command that moves the folder aside to a name beside the installs folder (so the setup wizard does not take it for an earlier install), and it never deletes anything. Before it makes anything, the installer also looks for Git, bubblewrap and the system Python at `/usr/bin/python3`, and names every one that is missing together. On a Git checkout it stops until Git is installed, because installing Git afterward would name the release differently and make a second full install.

Everything after `--` goes to the wizard. For example, to ask for plain text with no color:

```bash not-tested=changes-services
./install.sh -- --plain
```

Run `./install.sh --help` to see all options.

> **Note:** The installer never deletes anything. If a folder for the same release already exists and is not provably the same install, the installer stops and names it. Move it aside yourself if you mean to replace it.

## What the wizard does next

The installer ends by starting the setup wizard from the new environment. The wizard numbers its steps and checks the real state before each one. It writes ForgeCommand's configuration, the `forgecommand` command in `~/.local/bin` and the user service, each after your yes. It does not ask where your agent tool keeps its configuration, because ForgeCommand writes each run's configuration itself. Then it connects your model server, imports a Fleet, qualifies it and, after you type yes, activates it. Qualification takes several minutes ([how long it takes, and how to change the limits](setup-wizard.md#the-model-server)). The wizard also registers your repository before it starts the service: it asks for the checkout's full path and its visibility, shows the entry, and records it after your yes.

You can stop at any time by pressing Ctrl-C. The wizard prints "Stopped: you pressed Ctrl-C. Nothing is undone." and the command to continue. In a run at a terminal without `--answers`, keys you press after the wizard's last question are dropped when it ends, so they never run as commands at your shell. If the wizard stopped before it wrote the `forgecommand` command, run `./install.sh` again with the same options. It reuses the environment it made, and the wizard continues where it stopped. The steps before it are checked again quietly, without asking your earlier answers again, and any step whose state has changed is asked again with a plain reason. After that step, continue with:

```bash not-tested=changes-services
forgecommand setup wizard --resume
```

If you run `./install.sh` again at a terminal within 30 minutes of a setup that finished, the wizard first asks "Setup finished at TIME (Fleet NAME qualified). Start setup again? \[y/N]". Type y to go on, for example to upgrade. Enter or n stops there: your setup is not changed, the wizard says "Stopped: You chose Exit. Nothing was changed." and it exits with status 1.

The command in `~/.local/bin` runs the environment the installer made, so it keeps working after the installer has finished. Until the wizard has written it, type the command with the full path the installer printed after "Command:" (it ends in `venv/bin/forgecommand`). To check that it runs:

```bash
forgecommand --version
```

The [Set up with the wizard](setup-wizard.md) guide describes every step and what to do when one fails. When the wizard says Complete, go on to [Open the dashboard and sign in for the first time](#open-the-dashboard-and-sign-in-for-the-first-time).

## Open the dashboard and sign in for the first time

This is the path from "setup complete" to an open Work page when you use ForgeCommand on the machine you installed it on. The plain dashboard at `http://127.0.0.1:8765/` is read-only and opens the Status page. The Work, Review, Admin and Docs pages are on the sign-in page, which has its own address on this machine, `http://127.0.0.1:8766` by default.

First, look at what the wizard did. Its [sign-in page step](setup-wizard.md#the-sign-in-page-optional) asks "Open the sign-in page on this machine, at 127.0.0.1:8766, and then make the first administrator account?" and the default is yes. If you said yes and made the account, go straight to opening the page, below.

If you said no, turn the sign-in page on now. The first command shows the plan and changes nothing. The second makes the change, with the digest the plan printed, and restarts the controller service:

```bash not-tested=changes-services
forgecommand setup api-listener --plan
```

```bash not-tested=changes-services
forgecommand setup api-listener --confirm "<digest>"
```

Next, make the first administrator account and a setup code for it. If the second command above offered to do this and you said yes, both exist already. Otherwise run both; each asks its own yes or no, and the code is shown once:

```bash not-tested=changes-services
forgecommand account create "<account-name>" --role admin
```

```bash not-tested=changes-services
forgecommand account setup-code "<account-name>"
```

Then open `http://127.0.0.1:8766` in a browser on this machine. If you gave the wizard a different address, open that one; `forgecommand doctor` names it. On the Setup code tab, enter the code and choose a password of at least 12 characters; [Sign in](sign-in.md#sign-in-with-a-setup-code) describes the page. Select Work. The page opens as New project, and [Ask for work](ask-for-work.md#send-a-request) takes it from there.

If the page is not there, run `forgecommand doctor`: it shows whether the sign-in page is running and what to do. Once you are signed in, the Docs page shows these guides.

## A model server on another machine

Give the wizard the server's address when it asks, for example `https://192.0.2.20:9000/v1`. Give the IP address, because a name can change what it points to. If you give a name, the wizard looks it up and you choose one of the addresses it points to. Only this machine and private network addresses are accepted. A public address is refused, because it would send your prompts and code across the internet.

The normal way to reach a model server on another machine is verified HTTPS. The wizard asks how to trust the server (a fingerprint, a certificate file, the issuing authority's file, or the first certificate it shows); [Certificates](../operations/certificates.md) says what each certificate is and how to renew it. Plain `http://` to another machine is refused unless you choose it knowingly, because prompts and code would cross your network unencrypted.

Before you start, these must be true on the model host:

- The server listens on a port you can name. Setup needs an explicit port.
- The server's most tokens per reply (its output limit) is set. The controller sends no facts about the server without a port and an output limit.
- The server listens on the network, not only on `127.0.0.1`. The controller cannot reach one that listens only on `127.0.0.1`, unless a forward on the host's private address leads to it.
- A server in Docker runs in the foreground under one systemd service (`docker run --name <container-name>` without `-d`, or `docker start -a <container-name>`). A container with a restart policy, or one that belongs to a Compose project, is refused.
- One systemd service runs the server, and no socket unit starts it.

[Set up with the wizard](setup-wizard.md#a-model-server-on-another-machine) describes every prompt and the order of the steps on the controller and on the model host.

Qualifying a model server on another machine works through a ForgeCommand worker enrolled on that machine, the model host. On the model host, install only the worker and start its setup. Run it as an ordinary account, not root. If setup stops, run the same command again: it continues where it stopped.

```bash not-tested=needs-remote-machine
./install.sh --worker
```

This installs the worker in its own folder, `~/.local/share/forgecommand-worker/<release>`, and touches nothing of a controller installed on the same machine. The wizard on the controller tells you when to go to the model host and what to type there. The installer prints the full path of the worker's command, `~/.local/share/forgecommand-worker/<release>/venv/bin/forgecommand-worker`. The install puts nothing in `~/.local/bin`, so that command is not on your `PATH`: to run `forgecommand-worker` later, type that full path.

A model host with no network installs from a release bundle, the same way as the controller: copy the bundle and the source folder to it, then give the bundle folder. The checks and options are the ones in [From a release bundle](#from-a-release-bundle-offline):

```bash not-tested=needs-remote-machine
./install.sh --worker --bundle "<path-to-bundle>" --expected-sha256 "<digest>"
```

To enroll a machine without the wizard, make its code, approve it and look at its certificates, see [Add machines and look after certificates](machines.md).

## Where the files live

| What | Where |
|---|---|
| The environment and the install record | `~/.local/share/forgecommand/<release>` |
| The command | `~/.local/bin/forgecommand` |
| The user service | `~/.config/systemd/user/forgecommand-workstation.service` |
| Configuration and controller data | `~/.local/state/forgecommand` |
| The wizard's setup records | `~/.local/state/forgecommand-setup` |
| On a model host: the worker's environment | `~/.local/share/forgecommand-worker/<release>` |
| On a model host: the worker's state, identity and setup record | `~/.local/state/forgecommand-worker` |
| On a model host: the worker's user service | `~/.config/systemd/user/forgecommand-worker-<machine>.service` |
| On a model host: this machine's services list (owned by root) | `/etc/forgecommand-worker/machines/<machine>/services.json` |

If `XDG_DATA_HOME` is set, the environment goes under that folder instead.

`forgecommand` finds its controller on its own. It uses the first of these that applies: an explicit `--root`, the `FORGECOMMAND_ROOT` environment variable, the source checkout when you run it from one, and otherwise `~/.local/state/forgecommand`. That last folder is `$XDG_STATE_HOME/forgecommand` when `XDG_STATE_HOME` holds an absolute path. A command that needs a controller never creates the folder. If it does not exist, the command names the folder it looked at and says how to choose another.

The installer never deletes anything. `forgecommand setup reset` removes the release folders that hold an install record and pass its safety checks (see [Remove ForgeCommand](#remove-forgecommand)), and keeps any other. The folders below stay until you remove them. Each is safe to delete once you no longer need that release:

- Before you delete an old release folder, run `forgecommand backup schedule list` and check that its command is not inside that folder. An upgrade rewrites the schedule's unit to the stable `forgecommand` command, but a unit that was changed by hand is kept as it is, and a folder deleted under it leaves a schedule that makes no backups.
- An install that stopped before it finished, or a release folder that was moved aside, sits beside the others in `~/.local/share/forgecommand/`; remove the folder named in the installer's message with `rm -rf` and that path.
- On a model host, the worker's environment: `rm -rf ~/.local/share/forgecommand-worker/<release>`.
- For the Kubernetes setup (`./install.sh --kubernetes`): its environment is `~/.local/share/forgecommand-kubernetes/<release>`, and a copy of the image archive and chart is `~/.local/state/forgecommand-kubernetes/<release>`. Remove both with `rm -rf` and those paths after you uninstall the release from the cluster. The `<release>` folder is named after the source commit or the bundle's release, so a second release installs beside the first and never replaces it.

## After the install: the rest of the path

The wizard takes a new install through its steps in this order: prerequisites, the configuration and your repository, the service, and your model server and its connection. After those come an optional cloud model (an agent program you are signed in to, or a cloud provider's model API) and a Fleet imported from your model server. The last steps are the Fleet's qualification, activation, the agent tool, and the model jobs. [Set up with the wizard](setup-wizard.md) describes each one. A Fleet takes work only after it is qualified and a person activates it. A new controller is not paused, and activating does not change a pause you set yourself. After the wizard, `forgecommand status` shows `Paused: no`. To sign in and open the Work page, follow [Open the dashboard and sign in for the first time](#open-the-dashboard-and-sign-in-for-the-first-time). [Ask for work](ask-for-work.md) covers submitting a prompt. Later changes to models are in [Change a model](model-server-changes.md#change-a-model), and changes to jobs are in [the setup wizard](setup-wizard.md#the-jobs).

For looking after the install afterward:

- Upgrade: [Upgrade later](#upgrade-later), below.
- Backup and restore: [Make and check a backup](administer-from-the-cli.md#make-and-check-a-backup), [Copy a backup off the machine](administer-from-the-cli.md#copy-a-backup-off-the-machine) and [Restore a backup](administer-from-the-cli.md#restore-a-backup).
- Uninstall: [Remove ForgeCommand](#remove-forgecommand), below.

Backups can be scheduled with `forgecommand backup schedule` (see [Schedule backups](administer-from-the-cli.md#schedule-backups)). A worker machine is upgraded with its own command: see [Upgrade later](#upgrade-later). To run the installed service from a restored folder, use `forgecommand restore use-folder` (see [Restore a backup](administer-from-the-cli.md#restore-a-backup)).

## Read attachments and pictures

People can attach PDF files, `.docx` files and pictures to their requests. Plain text files need nothing extra. [The capability registry](../capabilities-deployment.md) describes what a deployment can do with each.

For PDF and `.docx` text there is no ForgeCommand setting to switch on. The controller reads a file when these programs are on the machine:

- PDF: the `pdftotext` program, installed under `/usr`. On Debian or Ubuntu the package is `poppler-utils`; on another system, install the package that provides `pdftotext`.
- `.docx`: Python at `/usr/bin/python3`.
- Both: the sandbox the file is read in, which is `bubblewrap` (`/usr/bin/bwrap`) and `prlimit` (`/usr/bin/prlimit`, from util-linux). On Ubuntu 24.04 or later also do [Allow the check sandbox on Ubuntu](#allow-the-check-sandbox-on-ubuntu-2404-or-later).

To check it, attach a small PDF and a small `.docx` to a message in a project. The sent message shows "Text read locally" for each. "Could not be read as text" comes with the reason. The `parsers` part of `GET /api/v1/capabilities/deployment` says whether the programs are installed; it does not start the sandbox, so `forgecommand doctor --prerequisites` is the check for that.

Pictures are read by a model. A model server on this machine reads them when all of these hold:

- Its entry has picture input on, `accepts_images`, set with `forgecommand setup endpoint pictures`. `max_pictures`, the most pictures in one request, is 1 when left out and can be 1 to 4.
- It has the role `vision`. `forgecommand setup endpoint add-roles` adds it to a configured server ([More model servers](setup-wizard.md#more-model-servers-advanced-optional) shows the other `setup endpoint` commands).
- The active Fleet's picture check passed for it. The check shows the model a generated picture.
- Its connection is on the planner list and qualified for that job, which `forgecommand jobs show` lists.

To turn a local picture reader on, the model behind the server must really read pictures. ForgeCommand does not check this. Its picture check only shows whether the model answers correctly, and a model that cannot read pictures will fail it or give wrong answers.

First, give the server the picture role if it does not have it yet. The plan changes nothing. Read it, then run the command it prints with its digest:

```bash not-tested=needs-model-endpoint
forgecommand setup endpoint add-roles local-server-1 --role vision --plan
```

The new Fleet version is qualified, and you are asked before it is activated. [Add a role to a model server](model-server-changes.md#add-a-role-to-a-model-server) has the details.

Then turn picture input on. This works only for a model server on this machine, and the server must have the `vision` role. `--max-pictures` is optional (1 to 4); without it the current value is kept.

```bash not-tested=needs-model-endpoint
forgecommand setup endpoint pictures local-server-1 --on --max-pictures 2 --plan
```

Run the command the plan prints, which ends in `--confirm` and a digest. The plan is refused when the active Fleet checked the server at another address. The change takes effect when the controller next reads its settings, once no worker is running. Last, check the reader with `image_analysis.local.available` in the same registry answer.

To stop sending pictures to the server, run the same command with `--off`. The `vision` role stays. An administrator signed in on the Admin page can do both with the pictures button on the server's block of the [Fleet card](admin-page.md#turn-pictures-on-or-off). In a project's + menu, the Images entry says "A picture can be read here." when the registry finds a local reader or a cloud route.

Without a local reader, a picture can be read in the cloud only when three things hold. An administrator has [turned cloud connections on](cloud-access.md#turn-cloud-connections-on-or-off), a cloud route that takes pictures is on the job list, and the person chooses "Allow cloud access for this request". A hosted API connection does not read pictures. Only an agent command-line tool of a kind that takes picture files does.

## Upgrade later

Upgrade in this order: the controller first, then each worker machine. A worker that reports its agent tool is understood only by a controller of this release or newer. An older controller refuses that report. A worker older than this release cannot be machine-tested, so it cannot take part in qualification until you upgrade it. After the upgrade, a new agent tool shows as a candidate and never runs work until it is qualified and a person activates it: see [Qualify, activate and roll back the agent tool](agent-tool.md#active-candidate-and-previous).

The steps below are in the order you do them.

### 1. Back up

Make a backup first, and copy it somewhere that is not this machine. An older release refuses a database that a newer release has changed, so the backup is how you go back. Add `--include-config` so the backup also holds the controller's configuration. The way back in [Go back to the earlier release](#go-back-to-the-earlier-release) then works without the upgraded folder:

```bash
forgecommand backup create --include-config
```

It prints the folder it wrote after "Backup written to". [Make and check a backup](administer-from-the-cli.md#make-and-check-a-backup) shows how to check it.

### 2. Upgrade the controller

Get the new release: a new copy of the source folder, or a new release bundle. From it, run the installer the same way you installed ([Install with one command](#install-with-one-command)), with the same options, for example `./install.sh` or `./install.sh --bundle "<path-to-bundle>" --expected-sha256 "<digest>"`. The new release installs beside the old one and never replaces it. This works over an install made by an older release too. The wizard finds the earlier install, lists what it found (the command, the service unit, the release folders, the running release) and offers a menu. When the `forgecommand` command or the service points to a different release than the one now running, the first choice is U Upgrade (otherwise it is C Continue). Choose Upgrade (U). It shows the change to the `forgecommand` command and the service unit, which are re-pointed at the new release, and asks before it writes. Your data folder is kept.

Then, when the service is still running the older release, the service step shows one plan and asks once. The plan pauses the controller and stops it handing out work, and it checks that no worker is running. If one is, it stops there with nothing stopped, and you choose retry when the work has finished. The plan then stops the service, upgrades the database, starts the service, and checks that the running program is the new release. If the controller is set to upgrade only on request, the plan names the schema change and its digest, and a verified backup is written first; otherwise the start upgrades the database after its own backup. If a scheduled backup unit still runs another release's program, the same plan lists it and the same yes rewrites it, also when the database is already current. A unit that no longer matches what `backup schedule` wrote is left as it is. Your declared model servers are kept as they are: Upgrade never offers to retire one and never asks you to declare it again. The controller stays paused and hands out no work after the upgrade; the steps that follow lead to qualifying the model servers again, and work resumes after that. You run no `upgrade plan` or `upgrade apply` by hand unless the wizard stops and says so.

With an answers file, set `"existing_install": "upgrade"`, `repair_service: true` under `configure` (re-point the command and the unit) and `upgrade_service: true` under `service` (the quiet, stop, upgrade and start plan). No model server name is needed. An Upgrade keeps the declared model servers; at a terminal, choose change at the model server step to retire or replace one (each change shows its plan and asks for your yes). An answers file never retires on an Upgrade, and says so.

An upgrade that raises the qualification suite keeps the active Fleet serving until its qualification expires: when nothing else in the Fleet changed, the Fleet step says "Fleet 'NAME' keeps serving; its qualification is valid until DATE. This release qualifies with suite version N; to move to it now, record a new Fleet and qualify it (choose Change); otherwise you are asked again when the qualification expires."

After an upgrade, every Fleet qualification is void, because the controller build changed. All work is refused until the Fleet is requalified and a person activates the new qualification. The wizard's step "The upgraded Fleet is requalified and its new qualification activated" comes after Fleet activation and before the agent tool step. It watches a requalification that is already running and prints a line when each model starts and ends, and at least one every 30 seconds. If none is running, it asks first and then starts one with `--no-activate`, so nothing is activated yet. It then shows each model's new qualification and runs `forgecommand agent-tool activate rq-0123456789abcdef`, which asks "Activate the new qualification for Fleet default now? \[y/N]". Answer n and the controller keeps refusing work. The wizard says so and says where to activate later: that command at a terminal, or Activate on the Fleet and qualification card on the Status page. An answers file never activates. To look at the job at any time, run `forgecommand qualification requalify-status`; it only reads.

The wizard recognizes an older release's command when it runs that release's `venv/bin/python` or `venv/bin/python3` (only those two names directly in the release's `venv/bin` are accepted, and no link is followed). If it cannot read the command, or the command does not name a release folder of this machine, it says so, never guesses, and offers only R Reset, S Start over, D Delete and X Exit. `forgecommand setup reset` names the release the command points to in its plan in the same way.

To see which release the command runs now:

```bash
forgecommand --version
```

### 3. Check the database

The wizard has already upgraded it, so this is only a check. The plan is read-only:

```bash
forgecommand upgrade plan
```

It should say `Upgrade plan: the database is already current`. If the wizard stopped with the service down and told you what to run, do it by hand: pause new work, drain the workers, stop the controller, then apply with the digest the plan printed. The apply step writes and checks a backup, runs the changes, checks the result and records the upgrade. Start the controller again after it. New work stays paused and the workers stay drained until step 4:

```bash not-tested=changes-services
forgecommand pause
forgecommand workers drain
systemctl --user stop forgecommand-workstation.service
forgecommand upgrade apply --confirm "<digest>"
systemctl --user start forgecommand-workstation.service
```

If the apply step refuses because workers still hold work, wait for them to finish and run it again. Do not add `--force-quiesce` unless you have decided to stop that work.

What the plan reports: the current and target schema, each pending migration with its digest, migrations that cannot be rolled back inside one transaction, free disk space, where the backup will go, whether a controller is running, and how to roll back. The plan digest also covers the database's identity (its two SQLite version counters, a digest of its schema text and its first audit row). A plan made for one database therefore cannot be confirmed against a different database at the same schema version, or against the same database after its schema changed. `upgrade apply` takes the controller lock and refuses while `serve` runs. It requires scheduling to be paused and workers drained unless you add `--force-quiesce`. Run again on an up-to-date database, it does nothing.

With `"schema_upgrade": "explicit"` in `config/controller.json`, which the container image uses, the controller refuses an older database and tells you to run `forgecommand upgrade plan`. With the key absent or set to `implicit`, the controller upgrades an older database when it starts.

Some releases add settings that older releases do not read. Export the settings before you upgrade with `forgecommand settings export settings.json`; the file holds no secret. An older release refuses a settings document that has a newer key, and an export taken after the upgrade may contain such keys, so it cannot be imported into the older release. To go back, run the previous release, restore the pre-upgrade backup, and import the export you took before the upgrade. Skill packages stay in `<runtime>/skills/`, and the older release does not read them. Importing reads a file of at most 1 MiB, and the whole settings document may hold at most 256 KiB.

An upgrade never rewrites your `config/` files. A configuration that leaves a key out gets the shipped default: no model, endpoint or repository ships, the utility model is used only when both `inference_utility_enabled: true` and `inference_utility_url` are set, and the limits are one worker and one model request at a time.

If the upgrade stops partway, see [If an upgrade stops partway](#if-an-upgrade-stops-partway).

### 4. Qualify the agent tool again

A new release can bring a new agent tool. It shows as a candidate in `forgecommand doctor` and in `forgecommand agent-tool status`, and the models' qualifications made with the old tool no longer let work run. Before you qualify, check one thing. If a model server on this machine runs in a container, and `doctor` or a qualification run says that its telemetry source does not name the container, record the container first. An older release may have recorded only the service. The `--local` form finds the service and the container from the model server's address, so you type nothing. Look at the plan, then confirm it with the digest the plan printed:

```bash not-tested=changes-services
forgecommand setup endpoint telemetry "<endpoint-id>" --local --plan
forgecommand setup endpoint telemetry "<endpoint-id>" --local --confirm "<digest>"
```

Skip that for a model server that does not run in a container, or whose source already names its container. Then qualify the agent tool against every model, activate the result with the job ID that `agent-tool qualify` printed, and let new work and the workers start again:

```bash not-tested=needs-model-endpoint
forgecommand agent-tool qualify
forgecommand agent-tool activate "<job-id>"
forgecommand resume
forgecommand workers resume
```

Qualifying runs every case against each model, so it can take several minutes. Passing switches nothing by itself: the tool runs work only after the activate step. [Qualify, activate and roll back the agent tool](agent-tool.md) explains both steps and how to go back.

### 5. Check the result

Ask for the readiness report, then for the health line:

```bash
forgecommand doctor
```

```bash
forgecommand health
```

`doctor` names anything that is not ready and what to do about it. If something is wrong and you must go back, follow [Go back to the earlier release](#go-back-to-the-earlier-release): an older release refuses the upgraded database, so you restore the backup from step 1 first.

### Go back to the earlier release

Use this after an upgrade finished and you want the earlier release back. If the upgrade stopped partway, use the `pre-v<schema>` database copy in [If an upgrade stops partway](#if-an-upgrade-stops-partway) instead. It is a copy of the database only, made just before the change, so it is the right choice only while the upgrade has not finished. After a finished upgrade, restore the backup from step 1. It holds the database, the request records, the attached files and the skills, and, when you made it with `--include-config`, the configuration too. A backup made without that option has no configuration, so the last step below carries it over from the upgraded folder, and you need that folder to still be there. Work made after the backup is lost.

1. Run the earlier release's `./install.sh` again and choose U Upgrade. It re-points the `forgecommand` command and the service unit at the earlier release. Then it stops with a message that begins "Failed: The database could not be checked against this release, so nothing was stopped or changed" and says the database is at a newer schema than this release. That stop is expected: the upgraded database is still in place. Choose X Exit. The `forgecommand` command now runs the earlier release.
2. Plan the restore into a new folder beside the data folder, read the plan, and apply it with the digest the plan printed: `forgecommand restore plan --from "<backup>" --into "<new-folder>"`, then `forgecommand restore apply --from "<backup>" --into "<new-folder>" --confirm "<plan-digest>"`. The restored controller starts emergency-stopped. [Restore a backup](administer-from-the-cli.md#restore-a-backup) explains the plan, including the authentication check and the folders a backup never holds.
3. Point the service at the restored folder: `forgecommand restore use-folder "<new-folder>" --yes --reason "Going back to the earlier release"`. It stops the service, carries over what the backup never holds, moves the upgraded folder aside (it is never deleted) and starts the service. Add `--plan` first to see what it will do.
4. Clear the emergency stop: `forgecommand clear-emergency-stop --reason "Back on the earlier release, checked"`.

Then check the result:

```bash
forgecommand status
```

It shows the earlier release's version and its schema.

### 6. Upgrade each worker machine

On each worker machine, install the new release with `./install.sh --worker` and confirm the switch. Or run `forgecommand-worker upgrade` from the new release, read the plan, then give its digest with `--confirm`. The steps, and what to do for a worker that does not run as a user service, are in [Upgrade a worker](machines.md#upgrade-a-worker).

### If an upgrade stops partway

Before it changes an older database, the controller writes a copy beside it: a file named `controller.sqlite3.pre-v<schema>-<time>.sqlite`, readable only by you. The schema is the database version the copy was made at. The migration runs in steps, and each step is kept as it finishes. If one fails, the database stays at the schema of the last good step. That is consistent, but neither the old release nor the new one runs on it until the upgrade finishes. The error says which schema the database is at now, which one this release needs, and which copy is which.

To go on, fix the cause the error names and run the upgrade again. It continues from where it stopped and reuses the copy while the database has not changed since it was made; otherwise it writes a new one.

To go back to the earlier release instead, follow these steps. The paths in them are placeholders, so use the paths in your error:

1. Stop ForgeCommand.
2. Move the database aside and keep it: `mv "<data-folder>/controller.sqlite3" "<data-folder>/controller.sqlite3.failed"`. Move `controller.sqlite3-wal` and `controller.sqlite3-shm` away with it if they exist; a leftover one would be read as part of the restored file.
3. Copy the pre-upgrade file made at the schema the earlier release used to the database path. If the error lists one copy, it is that one. If it lists several, the error shows when each was made. After an earlier try of this upgrade stopped partway, take the lowest one, made before the first try. If another upgrade finished in between, take the newest copy at the schema of the release you were running. An older copy loses the work done after it was made. Then: `cp "<data-folder>/controller.sqlite3.pre-v<schema>-<time>.sqlite" "<data-folder>/controller.sqlite3"`, then `chmod 600 "<data-folder>/controller.sqlite3"`.
4. Start the earlier release.

`forgecommand restore` does not take this file, because it only restores backup folders. If you upgraded with `forgecommand upgrade apply`, it made a full backup first: put that back with `forgecommand restore apply` instead.

## How the installer chooses packages

The installer uses the network through pip only. Pip uses your own pip settings (`pip.conf`, `PIP_INDEX_URL`, proxy variables), so a mirror or proxy you have set up for pip serves every download. That includes the one source archive that machines other than Linux x86_64 with Python 3.12 build a wheel from.

On Linux x86_64 with Python 3.12 the dependencies are checked against `deploy/wheelhouse/runtime.lock`, a list of exact files and their hashes. On any other machine (another operating system, another processor, or another Python version) the installer first fetches the same locked files into a private folder with `scripts/build_offline_bundle.py`. It checks them against `deploy/wheelhouse/MANIFEST.sha256`, installs the dependencies from that folder with no network and with their hashes required, and removes the folder afterward.

The build backend that builds ForgeCommand itself (setuptools) is installed first, by hash, from `deploy/wheelhouse/build.lock` (from the same private folder on those machines). ForgeCommand is then built with no build isolation, so pip never fetches a build tool unchecked.

The installer never falls back to installing dependencies unchecked. If a lock (`runtime.lock` or `build.lock`) or the builder is missing, or the files cannot be fetched and checked (for example when the package index cannot be reached), it stops. It says that nothing was installed from the network unchecked, and it leaves the half-made release folder as it is.

Either make the package index reachable and run the installer again: it recognizes the folder as its own unfinished install and carries on from there, so you do not move anything. Or install from a release bundle with `./install.sh --bundle DIR --expected-sha256 "<digest>"`, which is offline and hash-checked.

## Remove ForgeCommand

Before you remove anything, make a backup of the controller's data and keep a copy off this machine; [Make and check a backup](administer-from-the-cli.md#make-and-check-a-backup) and [Restore a backup](administer-from-the-cli.md#restore-a-backup) show how. `forgecommand setup reset` stops and disables the service. Then it removes only setup's own small files: the service unit file, the `forgecommand` command, the wizard's resume note, the release folders that hold an install record and are provably safe to remove, and the units of this controller's backup schedule (its timer and service, which it stops and disables first). The plan and the result list what reset removed and what it kept, for example a backup unit you changed by hand. Backups already made are not touched. It removes each only while it is unchanged since setup wrote it, and keeps any that were changed. Read the plan first, then confirm with its digest. The plan changes nothing:

```bash
forgecommand setup reset --plan
```

After you have read it, confirm with the digest it printed:

```bash not-tested=changes-services
forgecommand setup reset --confirm "<digest>"
```

Reset never deletes the controller data folder: it names it, and keeps it. After the reset has run, it prints what that folder holds and the exact command to delete it. Running that command is the destructive step. Reset does not run it; you do. The line looks like this, with your own folder:

```text
rm -rf --one-file-system -- /home/you/.local/state/forgecommand
```

That command removes the folder and everything in it at once and cannot be undone, so read the listing first. Reset keeps the setup evidence (plans, journals and apply records) in place.

The Delete choice in the installer and the setup wizard removes the data folder for you. The agent tool keeps a cache in that folder whose folders are read-only, and Git keeps its object files read-only. Delete gives itself write permission on a read-only folder or file you own, then removes it. It never follows a link, never leaves the folder it is deleting or crosses onto another file system, and never changes anything another user owns: a file that belongs to someone else still stops the delete, and the message names the reason. If a delete stopped part way, run Delete again and it finishes the job.

The plan that Delete and `forgecommand setup reset --plan` print keeps some folders and says why. An older setup record can name paths that are already gone. The plan counts those in one line, and `--verbose` lists them (`--json` always does). For a release folder that has no install record, and for the setup evidence, the plan adds its size, its newest change date and a short note on whether it is safe to delete. After a Delete that worked, the installer also lists what else ForgeCommand made, with the same size and date. That covers the setup evidence, the worker state folder that a machine enrollment writes (found by its `worker.json` file), and any data or setup folder that an earlier Start over set aside. It also covers the files setup wrote in its own state folder: the setup plan, profile and inspection, the Fleet and activation plans (these name your machines), the wizard's resume note, and the desktop notification state with its lock. It lists the empty folders left behind too: the release parent folder, the folder for changes to the removed service, and the setup state folder once its files are gone. A worker service from an older version (a `forgecommand-worker-` unit that is not enabled) is listed with the install folder it starts from, but only when that folder sits directly in the `forgecommand-worker` folder under your data folder. A folder anywhere else is not offered and is never removed; the listing says so, and the unit file is still offered. The records the Kubernetes setup and its restore keep in their own folders (saved values, the repair note, the release stamp and the restore hand-over) are listed by their exact names too. The installer asks once. Type `yes` to remove all of them, or anything else to keep them. Nothing is removed before the yes, and the closing lines say whether the setup evidence was removed or kept. Without a terminal it prints the commands for you to run. Keep and Start over never ask this. A file or folder that only has ForgeCommand in its name is not listed and is never touched.

To be shown the delete command with a listing of what is inside the controller data folder (database, configuration, Git data, worker results), add `--delete-data` to the plan and to the confirmation. Reset still does not delete the folder; copy it somewhere first if you are not sure:

```bash
forgecommand setup reset --plan --delete-data
```

```bash not-tested=changes-services
forgecommand setup reset --confirm "<digest>" --delete-data
```

The data folder is not named, and the reason is shown, in any of these cases:

- It is a link, your home folder, or reached through a link in its path.
- It has a mount point at or under it.
- It holds your home folder, the setup state folder or the install area.
- Setup's records do not show that setup wrote its configuration there.

Reset can only stop the service setup installed: if you started the controller some other way, stop it yourself before you run any delete command.

Reset works only on the default locations in the table above. If a setup record names a launcher, unit or setup file outside these locations and something is still there, or reset cannot check, reset names each such path and removes nothing. A recorded path that is gone is listed as "recorded, no longer present, nothing to remove" and does not stop reset.

To remove a model host's worker, use `forgecommand-worker reset`, which undoes what `forgecommand-worker setup` wrote for a model host. It is a separate command from `forgecommand setup reset`, and it runs on the model host. The worker's installer puts nothing in `~/.local/bin`, so type the full path of the command that the installer printed, `~/.local/share/forgecommand-worker/<release>/venv/bin/forgecommand-worker`, in place of `forgecommand-worker` in these commands. Read the plan first, then confirm with its digest:

```bash not-tested=needs-remote-machine
forgecommand-worker reset --plan
```

```bash not-tested=needs-remote-machine
forgecommand-worker reset --confirm "<digest>"
```

The plan changes nothing and runs no command. The confirmation stops and disables the worker's user service, removes the unit file only if it is unchanged since setup wrote it, and removes the setup record last. If it could not safely remove something, it keeps it, says why, and exits 1; fix the cause and run it again. The plan also prints `rm` lines for you to read and run yourself; reset never runs them. Reset does not remove the machine from the controller. `forgecommand machine list` shows the machine IDs. On the controller, an administrator ends its telemetry grant and then the machine:

```bash not-tested=needs-remote-machine
forgecommand machine telemetry-revoke --machine-id "<machine-id>" --actor "<your-name>" --reason "<reason>"
forgecommand machine revoke --machine-id "<machine-id>" --actor "<your-name>" --reason "<reason>"
```

The `--delete-data` plan does not need the service or the command to be there, so you can run it right after the first reset; each plan has its own digest. Install again after reset only if you mean to keep using ForgeCommand. If you kept the controller data folder, run `./install.sh` again. The wizard sees that your configuration is still there but the service unit and the `forgecommand` command are gone, shows you the plan, and rewrites only those two files after your yes. If you deleted the data folder, the install is a fresh one and the wizard asks its usual questions.

> **Note:** The controller data folder holds your tasks, decisions and records. Remove it only when you are sure you no longer need them, and copy it somewhere first if you are not.

## If something goes wrong

- The installer says Python is missing or too old. Run the command it printed for your system, then run `./install.sh` again.
- The installer says `ERROR: scripts/install_check.py is missing next to this installer.` Part of the folder is missing, so nothing was installed. Download or extract the bundle (or the source folder) again in full, and run `./install.sh` from inside that whole folder.
- The installer refuses a bundle. Do not install it. Rebuild it, or copy it again from where it was built, and check the checksum you were given. If the refusal says no `--expected-sha256` was given, pass the digest from the build's `SHA256SUMS SHA-256:` line.
- The installer says a folder already exists. It is not provably the same install, so it is left alone. Move that folder aside yourself, or install a different release.
- The install stopped partway (for example the package index could not be reached). The installer leaves what it made and names the folder. Fix the cause shown above it and run the installer again: it carries on from where it stopped, and you do not move anything.
- The installer says another install is already running. Only one install runs at a time for each product. Wait for the other one to finish, then run the installer again.
- A folder named `.staging.` followed by random letters is left next to your installs. A bundle install copies the bundle's files there and checks the copies before installing them, and it removes the folder when it finishes. If the installer was killed, the folder stays behind. It holds only that copy, so you can delete it.
- The installer says `pyproject.toml` asks to build with a program inside the source folder (`backend-path`). A source folder with no git history cannot prove that program is the released one. Install from a copy with its git history, or from a release bundle.
- pip cannot reach the network. A source-tree install needs it. Use a release bundle instead, which installs offline.
- A command stops with exit code 78 and a line starting `forgecommand: unsupported storage:`. The controller root is on a filesystem that is not supported, and the line names it. Nothing was changed. Move the controller state to a folder on a local disk (ext4, XFS or Btrfs) and run the command again with `--root PATH` naming that folder. The setup wizard does not take `--root`: it reads the `FORGECOMMAND_ROOT` environment variable, so start it with `FORGECOMMAND_ROOT=PATH ./install.sh` (the wizard checks the folder first and writes nothing on an unsupported one). If an earlier wizard run already wrote its configuration there, `forgecommand setup reset --plan` still runs on that filesystem so you can undo the install. Read-only commands such as `forgecommand status` still run on that filesystem, but they record nothing there, not even their own log line.
- The dashboard does not open. The right address is `http://127.0.0.1:8765/`, or the port you chose with [another dashboard port](setup-wizard.md#use-another-dashboard-port). Run `systemctl --user status forgecommand-workstation.service --no-pager` to see whether the service is running. Run `curl --fail http://127.0.0.1:8765/health` to see whether it answers. Run `journalctl --user -u forgecommand-workstation.service -n 100 --no-pager` to read its recent log. Do not bind the dashboard to `0.0.0.0` as a shortcut.
- The wizard stops. Nothing is undone. Run `forgecommand setup wizard --resume`, as the wizard says. If the shell answers that `forgecommand` is not found, the wizard stopped before it wrote that command: run `./install.sh` again with the same options instead.
