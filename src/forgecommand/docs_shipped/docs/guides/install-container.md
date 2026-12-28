# Install in a container

Run the ForgeCommand controller in a container with Docker Compose, then let the setup wizard configure it. To install for your own user on a machine instead, see [Install ForgeCommand](install.md).

## Install step by step

Do these seven steps in order to get a running install.

### 1. What you need

- Docker with the Compose plugin, running, and an account that may use it. [Tested with](install.md#tested-with) lists the versions ForgeCommand was checked on.
- A ForgeCommand source folder, for the Compose file `deploy/compose/compose.yaml`. Run every command below from its top level.
- The controller image: either a container bundle, which holds the image, or an image built from the source folder (the dependency files must be fetched first; [Build and pin the controller image](offline-bundle.md#build-and-pin-the-controller-image) lists the steps). [Build an offline bundle](offline-bundle.md) says which bundle is for which install. The one-host installer refuses a container bundle.
- An agent command-line tool, as one self-contained program file on this machine. ForgeCommand runs work only with a tool that has been qualified; the wizard asks for it and qualifies it.
- A model server that is already running, on this machine or on another machine on your private network. From inside the container, this machine has the name that Docker gives its host, `host.docker.internal` ([A model host on another machine](install-container.md#a-model-host-on-another-machine) says how it is used). The server must listen on an address the container can reach, not only `127.0.0.1`.

### 2. Load the image from a bundle

Skip this if you built the image. For an install with no registry, check the container bundle first, then load its image. [Build an offline bundle](offline-bundle.md#verify-a-container-bundle) shows where the digest comes from:

```bash not-tested=needs-release-bundle
python3 scripts/build_offline_bundle.py verify "<path-to-bundle>" --expected-sha256 "<digest>"
```

```bash not-tested=needs-docker
docker load --input "<path-to-file>"
```

The second command takes the image archive in the bundle's `images` folder and prints the image name it loaded. If that name is not the one the Compose file uses by default, give it to the settings step in [Start the controller](#3-start-the-controller) as `--image`. It is written to a file, so every later command and every new terminal uses it.

### 3. Start the controller

The Compose file runs the controller with a read-only root filesystem, all capabilities dropped, a non-root user, and a named volume for its state. Docker Compose reads its settings from a `.env` file in the folder you run it in. One command writes that file for you, so that afterward every command on this page is plain `docker compose ...`, with no `-f` file and no `export`, in any terminal. It needs only the `docker` command and writes no secret.

First plan. This changes nothing and exits with the status 4, which means a plan was shown. It lists the exact lines it would write and a plan digest. Name the agent program to mount (the container ships none), and the image if you loaded one with another name:

```bash not-tested=needs-docker
sh deploy/compose/settings.sh plan --overlay agent --agent-program "<path-to-agent-program>" --image "<image-name>"
```

Then run the command the plan printed, which is the same options with `apply --confirm` and the digest. It keeps every other line already in `.env`, keeps a copy of the old file, and asks Compose to resolve the files and values; if Compose does not use them, it puts the old file back and tells you:

```bash not-tested=needs-docker
sh deploy/compose/settings.sh apply --confirm "<plan-digest>" --overlay agent --agent-program "<path-to-agent-program>" --image "<image-name>"
```

The controller container may use 4g of memory by default, and checks of large repositories run inside it. If they are killed for running out of memory, add `--memory-limit 6g` (or another size) to the same two commands. Leave out `--image` when the image has the default name, and leave out the agent options to start without an agent program (the wizard then stops at the agent step, and you run the settings step again with them). The sections below change settings the same way. If an old `export` of one of these values is still set in your shell, the command says so and stops, because the shell would override the file; unset it first. Now start the controller in the background, check that it is running and read its log:

```bash not-tested=needs-docker
docker compose up -d
docker compose ps
docker compose logs forgecommand
```

The controller's own dashboard listens inside the container only. Nothing is published to the host until you turn on the authenticated listener, below.

Run one container per state volume, because the database has a single writer. Do not run the container with host networking (`network_mode: host`). The image lets the listener bind to any address inside the container's own network, and on the host's network that would listen on the host's interfaces.

### 4. Let the checks run their sandbox

Work the controller accepts is checked inside a sandbox, and Docker's default security profiles stop a container from building one: the checks then fail closed and changed work cannot be approved. The project ships a profile and a Compose file that lift only that limit. Do this once on the Docker host, before the wizard. First load the AppArmor profile, which needs administrator rights and changes the host's security policy, so read the profile first. Skip this block on a host without AppArmor:

```bash not-tested=needs-admin
sudo apparmor_parser -r -W deploy/security/apparmor/forgecommand-check-sandbox
sudo aa-status | grep forgecommand-check-sandbox
```

Then add the sandbox override through the settings step. On a host without AppArmor, add `--apparmor unconfined`, which relaxes only AppArmor. Plan first, then apply with the digest the plan prints, then start the controller again:

```bash not-tested=needs-docker
sh deploy/compose/settings.sh plan --overlay check-sandbox --apparmor unconfined
sh deploy/compose/settings.sh apply --confirm "<plan-digest>" --overlay check-sandbox --apparmor unconfined
docker compose up -d
```

The setting is kept in `.env`, so every later `docker compose up -d` keeps the override. The settings you made before stay as they are.

The override changes three security options and nothing else. The container still runs as user 10001 with a read-only root, every capability dropped and `no-new-privileges`. Do not use `--privileged` or extra capabilities for this; the sandbox does not need them.

- `seccomp` is set to `deploy/security/seccomp/forgecommand-check-sandbox.json`, which allows `clone`, `unshare`, `mount`, `umount2` and `pivot_root` so the sandbox can build its own namespaces.
- `apparmor` is set to the `forgecommand-check-sandbox` profile (`FORGECOMMAND_APPARMOR_PROFILE` names another one). It allows user namespaces, mounts and `pivot_root`, which hosts such as Ubuntu 24.04 refuse without a rule.
- `systempaths` is set to `unconfined`. The sandbox mounts a private `/proc`, and the kernel allows that only when `/proc` is not masked.

Every process in the container can then create user namespaces, not only the check runner, which enlarges the kernel attack surface. Use the override on a host whose kernel you keep patched, and leave it off for a container that runs no checks. To go back, run the settings step with `--remove-overlay check-sandbox`; checks then fail closed again.

Confirm that the sandbox works. The line for the controller's checks must read healthy; if it says unavailable, read the remedy beside it and [Checks cannot run in the container](install-container.md#checks-cannot-run-in-the-container):

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint doctor
```

### 5. Run the setup wizard

The wizard takes a new install to Complete: repository, model server, qualification and jobs, one question at a time. Run it in the container:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint setup wizard
```

[Set up with the wizard](setup-wizard.md) says what each step asks. What the wizard cannot do from inside the container (restart or recreate the container it runs in) it prints as exact host commands. Run what it prints, verbatim: each is plain `docker compose ...`, so it uses the project and files from your `.env` file (run it from the repository root). At the repository step it names the projects volume, `/var/lib/forgecommand-projects`, and prints the `docker compose ... exec forgecommand git clone ADDRESS /var/lib/forgecommand-projects/project` command that puts a checkout there; the path you answer must be inside the container, such as `/var/lib/forgecommand-projects/project`. After each hand-off, continue where the wizard stopped:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint setup wizard --resume
```

If the wizard stops at "The check sandbox works", the container was started without the sandbox override: Docker's default security profile can stop the checks' sandbox. The wizard prints the exact command to start again with `compose.check-sandbox.yaml`; the host steps, including loading a security profile as an administrator, are in [Let the checks run their sandbox](install-container.md#4-let-the-checks-run-their-sandbox). It also stops at the agent step if the program you mounted is not a real agent command-line tool that passes its qualification check. Repeat until the wizard says Complete. For a model server on another machine, [Set up with the wizard](setup-wizard.md#the-model-server) lists what must be true on the model host, and [A model host on another machine](install-container.md#a-model-host-on-another-machine) turns on the container's worker listener.

### 6. Check the install

Check the controller's health and status from inside the container. A new install reads rollout mode SHADOW and cloud off:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint health --probe --require-controller
docker compose exec forgecommand forgecommand-entrypoint --json status
docker compose exec forgecommand forgecommand-entrypoint --json settings show
```

The image has its own health check, which runs the first command every 30 seconds after a 40-second start period; the Compose file adds none. Docker marks the container unhealthy after 3 failures, and `docker compose ps` shows the result. The Compose file limits the container to 4g of memory and 512 processes, so [Start the controller](#3-start-the-controller) shows how to raise the memory.

### 7. Reach the controller from the host

The authenticated listener is off by default. To turn it on, publish it on the host's loopback only and start again. The listener is https-only unless you choose otherwise: a listener on a non-loopback address inside the container (`0.0.0.0:8766`) stays closed until the controller serves https itself (`web_tls` `own`). The commands below make the other choice, plain http, on purpose with `--allow-plain-http`; that is right only for a first install you reach through the host-loopback port, because sign-in credentials and tokens are then not encrypted. The controller does not start the listener until some way to sign in exists (a token, an account with a password or setup code, or a sign-in provider), so issue a token first, then start with the listener:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint token issue --principal "<account-name>" --kind human --scope read --expires-in 12h
sh deploy/compose/settings.sh plan --listen 0.0.0.0:8766 --allow-plain-http
sh deploy/compose/settings.sh apply --confirm "<plan-digest>" --listen 0.0.0.0:8766 --allow-plain-http
docker compose up -d
```

The token is printed once; keep it where only you can read it. It is not stored in `.env`, which holds no secret. The plan and the apply print "Listener transport: PLAIN HTTP", and `FORGECOMMAND_API_ALLOW_PLAIN_HTTP=1` is written into `.env` for you. To go back to https only, run the settings step with `--unset allow-plain-http`; to turn the listener off, run it with `--unset listen` (which also removes the plain-http choice). The listener is then reachable on `127.0.0.1:8766` of the host. [Issue access to a device](administer-from-the-cli.md#issue-access-to-a-device) says what the scopes allow.

## Upgrade

The container does not migrate its database when it starts. The new release refuses a database that is behind it, so starting a newer image on an old volume only makes the container restart again and again. Load or build the new image, then let `upgrade.sh` do the upgrade. The plan is read-only and prints the exact apply command with its digest:

```bash not-tested=needs-docker
sh deploy/compose/upgrade.sh plan --image "<image-name>"
sh deploy/compose/upgrade.sh apply --image "<image-name>" --confirm "<plan-digest>"
```

`apply` pauses and drains the running controller and writes a backup on it (and stops, with nothing stopped, if that fails). Then it stops the controller, runs the migration with the new image and records the new image through the settings step. Last, it starts the controller and waits until it is healthy. It then prints the commands that resume only what it paused; nothing is resumed for you. If a new image is already restart-looping on an old volume, the plan says the controller is not running, and `apply` then needs `--force-quiesce`; it relies on the migration's own verified backup.

Then check the health again, as in [Check the install](#6-check-the-install). If the migration fails, the new image is not started and the old image is untouched; the message names the backup. If the database was changed, restore that backup to a fresh volume with [Restore](#restore). The upgrade's output names the schema the database stopped at and the copy of it written before the change; [If an upgrade stops partway](install.md#if-an-upgrade-stops-partway) explains the file and the steps to go back or to continue.

## Back up

Write a backup with the configuration included, then check it. `backup create` prints the backup's folder name; give that name to `backup verify`:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint backup create --include-config
docker compose exec forgecommand forgecommand-entrypoint backup verify "<path-to-file>"
```

The backup stays in the state volume. A backup never holds the machine authority, the credential key or the saved folder copies. A backup made by an older release also lacks the files attached to requests, the skill packages and the request records. The restore command in [Restore](#restore) carries those over from the old volume, so keep that volume until a restore is checked.

## Copy a backup off the volume

A backup on the state volume is not a safeguard against losing the machine or the volume. Copy it to a place outside Docker. Give the backup's folder as the folder `backup create` printed, without the leading `/var/lib/forgecommand/` (it begins `.runtime/backups/`). This runs on your machine:

```bash not-tested=needs-docker
docker compose cp "forgecommand:/var/lib/forgecommand/<path-to-backup>" ./state-backup
```

Keep the copy, and the digests you wrote down (the manifest digest, `manifest_sha256`, proves every file; the database digest proves the database only), somewhere other than this machine.

## Schedule backups

One command from the repository folder schedules `backup create` with a timer in your own account's service manager (a systemd user timer on the host). It does not run as root and needs no `sudo`. Each run makes a scheduled backup inside the controller container, then removes the oldest scheduled backups beyond the number you choose to keep. The backups stay in the state volume, so you still have to copy them off the machine, as in [Copy a backup off the volume](#copy-a-backup-off-the-volume).

Plan it first. The plan changes nothing. It shows both unit files in full, where they go (your `~/.config/systemd/user` folder, or `$XDG_CONFIG_HOME/systemd/user`), what is kept, and a plan digest. The options are `--every daily|weekly` (default daily; weekly runs on Monday), `--at HH:MM` (default 03:00), `--keep N` (1 to 365, default 7) and `--include-config`. With the settings from [Start the controller](#3-start-the-controller) in `.env`, the timer runs plain `docker compose` in this folder, so it uses the same files and values as your commands. Without them, put the files after `--` (for example `-- -f deploy/compose/compose.yaml`); they are written into the unit as absolute paths:

```bash not-tested=changes-services
sh deploy/compose/backup-schedule.sh plan --every daily --at 03:00 --keep 7
```

When the files and the retention are what you want, apply it with the digest the plan printed. A file already at either place that this script did not write is never replaced:

```bash not-tested=changes-services
sh deploy/compose/backup-schedule.sh apply --confirm "<plan-digest>" --every daily --at 03:00 --keep 7
```

Show what is installed for this compose file, with the next run when your service manager reports it:

```bash not-tested=changes-services
sh deploy/compose/backup-schedule.sh list
```

Remove it the same way: the first command prints a plan and a digest, the second stops the timer and deletes only the two unit files the script wrote. No backup is touched:

```bash not-tested=changes-services
sh deploy/compose/backup-schedule.sh remove
sh deploy/compose/backup-schedule.sh remove --confirm "<plan-digest>"
```

With `--keep 7` the schedule keeps the newest 7 scheduled backups that verify and removes older ones. Backups you make yourself, pre-upgrade backups and any backup that does not verify (it may be the only copy) are never removed by the schedule. If `systemctl --user` is not available (some servers have no user session), the command says so and writes nothing; run the backup command from your own scheduler on the host instead.

## Restore

One command from the repository folder restores a backup into a new state volume and points Compose at it. It needs only the `docker` command. The current volume is never written to and nothing is removed, so you lose nothing if a restore goes wrong. You change no file yourself: the command writes the new state volume into the same `.env` file as the settings step.

First plan. This changes nothing. Give the backup's folder name: the last part of the path `backup create` printed, without the folders before it:

```bash not-tested=needs-docker
sh deploy/compose/restore.sh plan --backup "<backup-name>"
```

The plan names the new volume it would create and lists the items it would carry over from the old volume. It ends with the full `apply` command, with the plan digest filled in (it adds the old volume and the image the script found; the shorter form below does the same).

If the backup is a copy you made with [Copy a backup off the volume](#copy-a-backup-off-the-volume), put it in a folder on this machine and add `--backup-dir "<folder-on-host>"`. A copy cannot be authenticated, so also give the database digest you wrote down, as `--expected-sha256 "<digest>"`.

If the plan says the backup cannot be authenticated (a backup from another controller, or a copy), give the manifest digest (`manifest_sha256`) you wrote down when you made the backup to both commands with `--expected-sha256 "<manifest-digest>"`; it proves every file. The database digest is also accepted but proves only the database: then the plan lists the configuration and documents nothing proves under `unverified_files`, and `apply` restores the backup only when you add `--accept-unverified-config`. Read those files in the plan before you add it; a changed `config/controller.json` could name another program for the controller to start.

Then run the command the plan printed. It stops the controller and restores into a new volume. It carries over the items a backup never holds (the credential key, the machine authority and saved folder copies, and for a backup from an older release the attached documents, skills and requests). Then it switches Compose to the new volume and starts the controller:

```bash not-tested=needs-docker
sh deploy/compose/restore.sh apply --backup "<backup-name>" --confirm "<plan-digest>"
```

With the settings from [Start the controller](#3-start-the-controller) in `.env`, both commands use them for the stop and the start. Suppose you started the stack another way, with overlay files, and `.env` has no `COMPOSE_FILE`. Then the commands read the Compose files from the running controller container and print them. If one of those files is missing on this host they refuse and name the files to pass. The commands read the project name from the running controller container, so you need to give your own project name only when no controller container is running: put it after `--` in both commands, for example `-- -p myproject`.

The restored controller starts emergency-stopped: it takes no work until you clear the stop. Check it first, then clear it with a reason that goes in the history (see [Emergency stop](#emergency-stop)):

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint --json status
docker compose exec forgecommand forgecommand-entrypoint clear-emergency-stop --reason "Restore checked, safe to resume"
```

A backup does not hold your repository checkouts, only their ids and paths, and this restore keeps the projects volume as it is. On the same machine your checkouts are therefore as they were. On a new machine, where the projects volume is empty, the restore plan lists each one under `missing_repository_paths`: clone each again from its remote at the same path, as in [Repositories after setup](#repositories-after-setup). Work that was never pushed to the remote, such as commits not pushed and changes not committed, is not in the backup and is lost, so push before you back up.

The old volume is kept as it was. To go back to it, or to move between the two, give its name to `use-volume`; it switches Compose and starts the controller again, and never creates or removes a volume:

```bash not-tested=needs-docker
sh deploy/compose/restore.sh use-volume "<volume-name>"
```

The script prints both volume names when it ends. Keep the old volume until you have checked the restored controller; remove either one yourself with `docker volume rm` only when you no longer need it. Keep beside the backup, outside Docker, the manifest digest you wrote down.

### Restore by hand

Use this only if `restore.sh` cannot run. It restores the database and its backup contents, not the items the script carries over from the old volume. `restore.sh plan` lists them, and `restore.sh apply --no-carry` prints them again at the end, so copy each one yourself from the old volume if it still exists, keeping its mode. A restored volume with no `config/controller.json` would start with the image's default configuration, so copy the old volume's `config/` too when the backup was made without `--include-config`. First create a fresh volume with the labels Compose expects, `docker volume create --label com.docker.compose.project=forgecommand --label com.docker.compose.volume=forgecommand-state forgecommand_forgecommand-state-restored`. Then stop the stack, and plan and apply with the old volume mounted read-only at `/backup`. The plan's digest covers both paths, so give the same `--from` and `--into` to both commands, and add `--confirm` with the full digest from the plan's last line to `apply`:

```bash not-tested=needs-docker
docker compose down
docker run --rm \
  --volume "<old-volume-name>:/backup:ro" \
  --volume forgecommand_forgecommand-state-restored:/restored \
  "<image-name>" restore plan \
  --from "/backup/.runtime/backups/<backup-name>" \
  --into /restored --expected-sha256 "<digest>"
```

Apply the plan the same way, with `apply` in place of `plan` and `--confirm "<plan-digest>"` added. If the old volume still exists, copy the configuration and the items from it into the new one with one throwaway container, as user 10001 with no network. The `/target/.runtime` folder must end up 0700. The loop skips an item the old volume lacks and never overwrites one the restore wrote, and it stops when neither the backup nor the old volume has `config/controller.json`:

```bash not-tested=needs-docker
docker run --rm --user=10001:10001 --network none --cap-drop ALL --read-only \
  --volume "<old-volume-name>:/source:ro" \
  --volume forgecommand_forgecommand-state-restored:/target \
  --entrypoint sh "<image-name>" -c '
  set -e
  if [ ! -f /target/config/controller.json ]; then
    [ -f /source/config/controller.json ] || { echo "STOP: no config/controller.json"; exit 1; }
    mkdir -p /target/config
    for entry in /source/config/* /source/config/.[!.]*; do
      [ -e "$entry" ] || continue
      [ -e "/target/config/$(basename "$entry")" ] && continue
      cp -a "$entry" /target/config/
    done
  fi
  mkdir -p /target/.runtime
  chmod 0700 /target/.runtime
  for item in .runtime/state/machine-ca .runtime/state/web-tls .runtime/state/credential-key .runtime/state/oidc .runtime/state/keys .runtime/state/backup-hmac.key .runtime/documents .runtime/skills .runtime/requests .runtime/folder-copies .runtime/backups .runtime/setting-change .runtime/endpoint-add .runtime/endpoint-telemetry .runtime/endpoint-upgrade .runtime/endpoint-remove .runtime/model-change .runtime/repo-add agent-program; do
    [ -e "/source/$item" ] || continue
    [ -e "/target/$item" ] && continue
    mkdir -p "$(dirname "/target/$item")"
    cp -a "/source/$item" "/target/$item"
  done'
```

Then run `sh deploy/compose/restore.sh use-volume forgecommand_forgecommand-state-restored`, which switches Compose and starts the controller, and clear the emergency stop as in [Emergency stop](#emergency-stop).

## Stop and remove

Stop the controller and remove its container. The state volume is kept, so the next start attaches to the same data:

```bash not-tested=needs-docker
docker compose down
```

To remove the volumes too, add `--volumes`. That deletes `forgecommand-state` (the database, accounts, configuration, keys and the backups kept on it) and `forgecommand-projects` (the project checkouts, including work never pushed to a remote). This cannot be undone. Make a backup first, and copy it somewhere outside the volume:

```bash not-tested=needs-docker
docker compose down --volumes
```

## Reference

This part covers one option or task at a time. Each topic stands on its own.

### Run the setup without prompts

For a repeatable setup, give the wizard an answers file instead of answering at a terminal. [Run it without prompts](setup-wizard.md#run-it-without-prompts) says what goes in the file and which steps it cannot answer. The file never holds a key. It stops before the model connection is added unless the file names that connection's exact id to confirm it. Without that id, you finish with the wizard at a terminal as above. Write the file on your machine first, and keep it private (`chmod 600 answers.json`).

The container's root filesystem is read-only, so send the file on standard input into the state volume. Run this on your machine; it needs `-T` and no terminal:

```bash not-tested=needs-docker
docker compose exec -T forgecommand sh -c 'umask 077; cat > /var/lib/forgecommand/answers.json' < answers.json
```

Run the wizard with the file. It does the steps it can answer from the file and stops at the first one that needs you. It prints the step and the reason, and exits with status 1 whenever setup is not complete:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint setup wizard --answers /var/lib/forgecommand/answers.json --plain
```

No agent command-line tool in the container yet? Put `"agent-program": {"skip_agent_program": true}` in the file ([Set up without the agent tool](setup-wizard.md#set-up-without-the-agent-tool)). The wizard then does every step that does not need the agent tool and ends with "Set up except the agent tool" and exit status 3. That is not Complete; give `agent_program` and leave `skip_agent_program` out, then run with `--resume`.

When it stops, it says at which step and why. The file names the agent program in an `agent-program` answer ([Run it without prompts](setup-wizard.md#run-it-without-prompts)); without one, or with a program that is not a real agent tool, it stops at the agent step. A setup that gets past that stops at the model connection step, unless the file gives `confirm_connection` with the connection's exact id ([Run it without prompts](setup-wizard.md#run-it-without-prompts)). Add a model server without prompts as in [Add a model server](#add-a-model-server), or finish by hand with `--resume` at a terminal, as in [Run the setup wizard](#5-run-the-setup-wizard). Then remove the file:

```bash not-tested=needs-docker
docker compose exec forgecommand rm /var/lib/forgecommand/answers.json
```

### Run behind a reverse proxy

You set up the proxy yourself. ForgeCommand does not install, configure or check one, and the wizard and the Admin page have no proxy step. This section covers only the controller's side: which browser address to accept and which gateway to believe. Point the proxy at the authenticated listener on port 8766.

Tell the controller the address the browser shows, as `scheme://host[:port]` with no path and no wildcard. The command shows the change and prints the command that confirms it:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint setup setting api_allow_origins --add https://ops.example.test
```

If the listener serves plain http (`--allow-plain-http`) and the proxy forwards a public host name, the controller must also know that name. A plain listener on every interface answers only address literals and `localhost`, and refuses any other name with "does not name an address this listener serves". Give the name once with the settings step, apply the plan, and start again. Write the name as the browser sends it, a bare name for the default port or `name:port`; repeat `--allow-host` for several names, and remove them with `--unset allow-host`:

```bash not-tested=needs-docker
sh deploy/compose/settings.sh plan --listen 0.0.0.0:8766 --allow-plain-http --allow-host ops.example.test
```

Behind a gateway, every request reaches the controller from the gateway's address, so everyone shares one sign-in wait and the audit trail names the gateway. To use each person's own address, name the gateway to believe: an address or a network, never a name, and not `0.0.0.0/0`. The controller reads this list only when it starts, so restart it:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint setup setting trusted_proxies --add 192.0.2.0/24
docker compose restart forgecommand
```

The controller then reads `X-Forwarded-For` from the right, skips every trusted gateway and takes the first other address. The header from any other sender is ignored. Make sure the proxy appends to the header and that clients reach the controller only through it. A connection from the controller's own machine is also believed, so behind a local port forward or SSH tunnel whoever uses the forward can choose the address the controller records.

A proxy that ends TLS should send `Strict-Transport-Security` itself. The controller sends it only from its own https listener, and only after an administrator turns on the setting `listener_strict_transport_security`.

### Accounts, set-password links and device tokens

Accounts and device tokens are made in the container with the same commands as on a machine; [Administer from the command line](administer-from-the-cli.md#create-accounts-for-people) explains each. Running a command with `docker compose exec` acts as the local operator, with administrator rights, so limit who may use Docker on this machine. Create an account and list the accounts:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint account create Alex --role admin --yes
docker compose exec forgecommand forgecommand-entrypoint account list
```

A person chooses their own password with a one-time setup code. It is shown once, works once and is valid for 24 hours; hand it over privately. `--no-qr` leaves out the QR code, and `--origin` names the address the sign-in link should use (see [Let a person choose their password](administer-from-the-cli.md#let-a-person-choose-their-password)):

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint account setup-code Alex --no-qr --yes
```

Issue a device its own access token, which is printed once, and list the tokens without their secrets. Then attach the device to the account; `<token-id>` is the Token ID the issue command printed (see [Issue access to a device](administer-from-the-cli.md#issue-access-to-a-device)):

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint token issue --principal reader-phone --kind human --preset dashboard-read --expires-in 30d --no-qr
docker compose exec forgecommand forgecommand-entrypoint token list
docker compose exec forgecommand forgecommand-entrypoint account attach reader-phone --account Alex --yes
```

Revoke a token when a device is lost. This cannot be undone:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint token revoke "<token-id>" --reason "phone lost"
```

### Look at the settings

Show the controller's stored settings, their version and which repositories may use a cloud connection, then the latest changes with who made them and why:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint settings show
docker compose exec forgecommand forgecommand-entrypoint settings history
```

### Cloud access and keys

Cloud access is off at install, and turning it on is described in [Turn cloud access on and off](cloud-access.md). The commands for keys are the ones in [Store a key](cloud-access.md#store-a-key) and [Rotate, test and remove a key](cloud-access.md#rotate-test-and-remove-a-key), run through `docker compose exec`. A key's value is never typed on a command line and never shown again.

Store a key. It is read from a file on your machine through standard input (`-T`), so it never appears in a command, in your shell history or in the container's process list. Keep the file private, and delete it afterward. `--host` is the one host the key may be sent to:

```bash not-tested=needs-docker
docker compose exec -T forgecommand forgecommand-entrypoint secrets add hosted-one --source encrypted --host api.example.test --yes < key.txt
```

List the stored keys, which shows names, hosts and status, never a value:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint secrets list
```

Rotating a key puts in a new value and switches it in. When connections use the key, it first proves the new value with one small call for each of them and changes nothing if a call fails; with no connection it says so and does not check the value. The new value comes from a file in the same way:

```bash not-tested=needs-docker
docker compose exec -T forgecommand forgecommand-entrypoint secrets rotate hosted-one --yes < new-key.txt
```

Test a key. This reads it now and asks each connection's provider for its model list; no prompt is sent. It needs a real hosted API:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint secrets test hosted-one
```

A key cannot be removed while a connection uses it. Remove the connection first, then the key, which wipes its value. These two commands act on a connection and a key you added earlier (here, a key and a connection called `hosted-one`, made with [Add a model server](#add-a-model-server)). Where they do not exist the commands are refused with `There is no model connection` or `There is no stored key`, and nothing is changed. Use the names of yours:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint models remove hosted-one --yes
docker compose exec forgecommand forgecommand-entrypoint secrets remove hosted-one --yes
```

Administrators always see every stored key on the Admin page, but typing a key's value there is off until you turn it on. The change is shown and asked y/N, so run it with `-it`, or add `--yes` in a script:

```bash not-tested=needs-docker
docker compose exec -it forgecommand forgecommand-entrypoint settings set keys.admin_entry on
```

An administrator who signed in as a person can then add or replace a key on the Admin page.

### Sign in through an identity provider

[Sign in through an identity provider](identity-provider.md) describes what to set up at the provider, how groups become roles, what `doctor` reports and what to do about each problem. This section covers only what differs in a container: where the files go, and how the commands run.

The return address to register at the provider is the dashboard address from [Reach the controller from the host](#7-reach-the-controller-from-the-host) followed by `/sign-in`, for example `http://127.0.0.1:8766/sign-in` when you reach the controller on the host's loopback port 8766. The provider must be reachable over HTTPS from inside the container, and its private certificate authority file is copied in as below.

Tell the controller which dashboard address the browser shows. The return address to register is that address followed by `/sign-in`, and the controller prints it only for an address it has been told to allow. It is the host address from [Reach the controller from the host](#7-reach-the-controller-from-the-host), as `scheme://host[:port]` with no path: `http://127.0.0.1:8766` when you open the controller on the host's loopback port 8766, or the address of your proxy. A proxy is set up by hand, outside ForgeCommand, and no particular proxy product is claimed as qualified. The command shows the change and prints the command that confirms it; run that one with the digest it prints:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint setup setting api_allow_origins --add "<dashboard-address>"
```

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint setup setting api_allow_origins --add "<dashboard-address>" --confirm "<plan-digest>"
```

Find the secret directory. It is a directory inside the controller's state volume, and the command prints it:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint sign-in oidc show
```

The container's root filesystem is read-only, so the files go into that directory on the state volume, and they must belong to the controller's user (not to you) and have the right mode. `docker compose cp` leaves the file owned by your user id on the host, which the controller refuses, and the container cannot change it. Instead, send each file through standard input (`-T`) to the controller's own command. That command runs as the controller's user, makes the directory (mode 700) if it is missing, sets the file's mode as it writes and checks the result. The secret never appears in a command or in the container's process list. Run these where the two files are, named `client-secret.txt` (the secret the provider gave you) and `provider-ca.pem` (the authority's certificate, a PEM file, only for a provider with a private certificate authority), or give the path of each after `<`:

```bash not-tested=needs-docker
docker compose exec -T forgecommand forgecommand-entrypoint sign-in oidc secret set < client-secret.txt
```

```bash not-tested=needs-docker
docker compose exec -T forgecommand forgecommand-entrypoint sign-in oidc ca set < provider-ca.pem
```

Each command prints the path it used. Use those paths, which sit in the directory that `sign-in oidc show` printed, as `<secret-directory>/client-secret` and `<secret-directory>/provider-ca.pem` below.

To rotate the secret, run the client secret command again with the new file. Keep your copy of the secret private, and delete it afterward.

Configure, test and turn off sign-in through the controller's command, with the same Compose files. The options and what they do are in [Configure and test](identity-provider.md#configure-and-test); `configure` and `disable` show the change and ask `y/N`, so run them at a terminal. The provider's address, client id, group names and label are yours:

```bash not-tested=needs-identity-provider
docker compose exec forgecommand forgecommand-entrypoint sign-in oidc configure --issuer "<provider-address>" --client-id "<client-id>" --secret "file:<secret-directory>/client-secret" --ca-file "<secret-directory>/provider-ca.pem" --admin-group "<admin-group>" --operator-group "<operator-group>" --label "<button-label>"
```

```bash not-tested=needs-identity-provider
docker compose exec forgecommand forgecommand-entrypoint sign-in oidc test
```

Check it, then try the sign-in page as in [Configure and test](identity-provider.md#configure-and-test). The check does not contact the provider:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint doctor
```

To turn it off, which also removes the provider's settings:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint sign-in oidc disable
```

### Add a model server

A model server can be added through the setup wizard, which also qualifies it, or without prompts with the commands below. In the container, `127.0.0.1` is the container itself, so give the address of the machine that runs the server as the container reaches it, as an IP address (for example `http://192.0.2.20:8000/v1` on a private network). The wizard is described in [Run the setup wizard](install-container.md#5-run-the-setup-wizard); when its Advanced step asks whether to declare more model servers, answer yes ([More model servers](setup-wizard.md#more-model-servers-advanced-optional) lists what it asks). A new container holds no machine enrollment; enrolling a model host needs the worker listener, which [A model host on another machine](install-container.md#a-model-host-on-another-machine) turns on.

Without prompts, declare the server in two steps. The first prints what would change and a digest, and changes nothing (it exits with status 4 on purpose). `--plain-http-statement` is your written statement that prompts and code cross your network unencrypted; it is needed for a server that is not on this machine and not behind https. Use the server's literal IP address both in the address and after `--private-target`:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint setup endpoint add model-server-1 --url "http://<server-ip>:8000/v1" --private-target "<server-ip>" --plain-http-statement "I accept unencrypted traffic to this server on my own network" --context-capacity 65536 --max-output-tokens 8192 --developer-role yes --plan
```

At a terminal the command asks for any of the three limits you leave out; a script (no terminal) must give all three, otherwise it stops with `SETUP_ENDPOINT_LIMITS_MISSING`, naming each missing option, and changes nothing. Then run the same command with `--confirm` and the digest the plan printed. The server's own model list is read first; nothing is sent to the server after that, and the server still has to be qualified before it gets work:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint setup endpoint add model-server-1 --url "http://<server-ip>:8000/v1" --private-target "<server-ip>" --plain-http-statement "I accept unencrypted traffic to this server on my own network" --context-capacity 65536 --max-output-tokens 8192 --developer-role yes --confirm "<digest>"
```

Connect a hosted API to a key you stored (see [Cloud access and keys](#cloud-access-and-keys)). The address must be https, up to and including the version, and the key must be bound to that address's host:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint models add hosted-one --kind hosted-api --api openai-chat --base-url "https://api.example.test/v1" --key hosted-one --model "<model-name>" --yes
```

Then list the model connections, what each is and which jobs use them:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint models list
```

A hosted API connection needs a stored key; see [Cloud access and keys](#cloud-access-and-keys). To take a connection away again, see the end of that section.

### A model host on another machine

A model server on a separate machine is enrolled as a worker. The controller in the container then needs its worker listener, a second network listener that only enrolled machines can use (TLS 1.3 with a client certificate, after a one-time code and your approval). It stays off until you add the overlay. Give the address of this Docker host that the model host can reach, for example `192.0.2.10`, and do not use `0.0.0.0` unless the network is isolated. Plan first, apply with the digest the plan prints, then start the controller again:

```bash not-tested=needs-docker
sh deploy/compose/settings.sh plan --overlay worker-listener --worker-address 192.0.2.10
sh deploy/compose/settings.sh apply --confirm "<plan-digest>" --overlay worker-listener --worker-address 192.0.2.10
docker compose up -d
```

Add `--overlay worker-listener --worker-address <address>` to the same command when you first run the settings step, if you already know the model server is on another machine. The listener publishes port 9443 on that address only.

On the model host, as an ordinary account, with the worker installed ([A model server on another machine](install.md#a-model-server-on-another-machine) lists what must be true there):

```bash not-tested=needs-remote-machine
forgecommand-worker self-test
forgecommand-worker enroll --controller 192.0.2.10:9443 --code -
```

The worker address is the one the wizard printed, such as `192.0.2.10:9443`. With `--code -` the command reads the one-time code from standard input, so it stays out of the process list. Paste it when asked, and never put it in a file or on the command line.

The wizard then asks for the last 16 digits of the machine's key fingerprint, and `enroll` does not print them. Only `forgecommand-worker setup` prints "This machine's key fingerprint ends:" with 16 digits in two groups of 8. To get them, enroll with `forgecommand-worker setup` instead of `enroll`: it asks what the machine is for, the controller's worker address and the one-time code, runs the self-test and enrolls. Keep that screen. `setup` refuses a worker folder that already holds an enrollment, so a machine already enrolled with `enroll` needs a new folder (`--root`) and a new code.

A model server given by host name, such as `models.example.test`, is stored as one exact address. From the container, the Docker host itself is `host.docker.internal`. The wizard looks the name up and asks you to type the address it lists.

### Read attachments and pictures

[The capability registry](../capabilities-deployment.md) describes what a deployment can do with PDF files, `.docx` files and pictures. In this install:

- PDF: the text cannot be read. The image has no `pdftotext` program, and no setting or override adds it. A PDF is still attached, and is listed by name.
- `.docx`: the image has what reads it, but the file is read in a sandbox, so do [Let the checks run their sandbox](#4-let-the-checks-run-their-sandbox). To check it, attach a small `.docx` to a message in a project; the sent message shows "Text read locally". The `parsers` part of `GET /api/v1/capabilities/deployment` says only that the programs are installed, even when the sandbox cannot start.
- Pictures, local model: the model server's entry needs picture input on (`accepts_images`) and the role `vision`. `forgecommand setup endpoint pictures` turns it on, as in [the host guide's picture steps](install.md#read-attachments-and-pictures). The model must really read pictures; ForgeCommand does not check this.
- Pictures, cloud: an administrator [turns cloud connections on](cloud-access.md#turn-cloud-connections-on-or-off), and the person chooses "Allow cloud access for this request". This needs an agent command-line tool of a kind that takes picture files on the job list; a hosted API connection does not read pictures.

### Repositories after setup

A repository is a Git checkout ForgeCommand may work in. [Look at your repositories](administer-from-the-cli.md#look-at-your-repositories), [Add a checkout after setup](administer-from-the-cli.md#add-a-checkout-after-setup) and [Pause and resume a repository](administer-from-the-cli.md#pause-and-resume-a-repository) describe the commands and what each answers. This section covers only what differs in a container: where the checkout goes, and that the entry is written through the running controller, with nothing stopped.

List the repositories, then look at one. A new container has none until setup registers the first, as in [Run the setup wizard](#5-run-the-setup-wizard):

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint repo list
```

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint repo show "<project-id>"
```

To add one, first put the checkout where the controller can reach it. The container keeps its checkouts in the projects volume, at `/var/lib/forgecommand-projects`, and the image has Git, so clone the repository there as the controller's user. `<repository-address>` is the address you clone from, and `<checkout-name>` is a new folder name of your choice. The container needs a route to that address and, for a private repository, the credentials Git asks for; a private repository over SSH needs a key in the container, which this guide does not set up:

```bash not-tested=needs-docker
docker compose exec forgecommand git clone "<repository-address>" "/var/lib/forgecommand-projects/<checkout-name>"
```

Plan the entry. This writes nothing and ends with status 4, which here means "waiting for your confirmation". Read the plan, then keep its digest. If it asks for `--provider` or says the default branch is not recorded, follow [Add a checkout after setup](administer-from-the-cli.md#add-a-checkout-after-setup) and plan again:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint repo add "/var/lib/forgecommand-projects/<checkout-name>" --visibility private --plan
```

Write the entry with the plan's digest and the same options. Run it in the running container, as above: the controller serves a control socket there, so it registers the repository live and nothing is stopped or started. A new `run --rm` container cannot see that socket and would refuse while the controller runs. The confirmation may refuse because the controller has no control socket (it was started before the upgrade that added one, or `FORGECOMMAND_CONTROL_SOCKET=off` is set: remove that setting first). Then recreate the container with `docker compose up -d --force-recreate forgecommand`, which keeps its volumes and briefly interrupts running work, and run the confirmation again. If it says another command holds the lock, wait for that command to end and run it again:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint repo add "/var/lib/forgecommand-projects/<checkout-name>" --visibility private --confirm "<plan-digest>"
```

List the repositories again, as above, to see the new one. Pausing a repository stops new work from starting in it until you resume it; nothing is deleted:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint repo pause "<project-id>"
```

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint repo resume "<project-id>"
```

The projects volume is not in a backup, because a checkout's remote is its backup. Importing a repository from a Git bundle reads the bundle on standard input, which this guide's command form does not show, so it is not described here. Cloud access per repository is on [Turn cloud access on and off](cloud-access.md#let-a-repository-use-the-cloud).

### Security assessments

A security-assessment connection lets the controller ask a separate assessment service to scan a target. [Connect a security-assessment service](security-assessments.md) describes what you need at the service, what the profile holds and what each command answers. This section covers the connection commands in a container: the key and the profile go in through standard input, and every command runs through `docker compose exec`. A connection is a record: registering, checking and probing it scan nothing, and a connection starts as `registered`, which no plan step can name.

The controller sends the key over an encrypted (https) address, or to a service on its own machine. It refuses to send a key over plain http to another machine, so the service's address must be an https address that the container can reach.

Store the key as in [Cloud access and keys](#cloud-access-and-keys): the value is read from a file on your machine through standard input (`-T`), never typed on a command line. `--host` is the host of the service's address, the one host the key may be sent to. Keep the file private, and delete it afterward:

```bash not-tested=needs-docker
docker compose exec -T forgecommand forgecommand-entrypoint secrets add assess-key --source encrypted --host "<service-host>" --yes < key.txt
```

The command that registers a connection reads a profile from a file, and the container's root filesystem is read-only. Save the profile from [Write the profile](security-assessments.md#write-the-profile) as `quick-scan.json` on your machine, then send it on standard input into the state volume, as for [the setup answers](#run-the-setup-without-prompts):

```bash not-tested=needs-docker
docker compose exec -T forgecommand sh -c 'umask 077; cat > /var/lib/forgecommand/quick-scan.json' < quick-scan.json
```

Register the connection with the same plan and confirm pair as on the host. The plan changes nothing and prints a digest; run the second command with that digest. Use the same options in both. Repeat `--target` for each target; the address ends in `/api`:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint assessments add --id assess-one --name "Example assessment" --url "<service-address>" --key assess-key --target 11111111-1111-4111-8111-111111111111 --target 22222222-2222-4222-8222-222222222222 --profile quick-scan=/var/lib/forgecommand/quick-scan.json --plan
```

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint assessments add --id assess-one --name "Example assessment" --url "<service-address>" --key assess-key --target 11111111-1111-4111-8111-111111111111 --target 22222222-2222-4222-8222-222222222222 --profile quick-scan=/var/lib/forgecommand/quick-scan.json --confirm "<plan-digest>"
```

List the connections, then look at one. The listing shows profiles by name only, and never a key:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint assessments list
```

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint assessments inspect assess-one
```

Change a connection with a plan and a confirm. Giving `--target` or `--profile` replaces the whole list, so repeat the option for every item you want to keep. Turning a connection on is a recorded decision, and after it a plan step may name the connection:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint assessments edit assess-one --name "Renamed assessment" --plan
```

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint assessments edit assess-one --name "Renamed assessment" --confirm "<plan-digest>"
```

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint assessments enable assess-one --plan
```

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint assessments enable assess-one --confirm "<plan-digest>"
```

Probe the connection. A probe asks the service which targets and scanners it has and which of your registered targets are missing. It is read-only: at most three requests and no run. Show the plan, then run it with its digest. A missing target is not an error of the probe; the exit status is 0 when the service answered as expected and 1 when it did not:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint assessments probe assess-one --plan
```

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint assessments probe assess-one --confirm "<plan-digest>"
```

Turn a connection off, which stops a new plan step from naming it, and remove it. Removal is refused while unfinished work still refers to the connection. The stored key stays until you remove it:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint assessments disable assess-one --plan
```

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint assessments disable assess-one --confirm "<plan-digest>"
```

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint assessments remove assess-one --plan
```

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint assessments remove assess-one --confirm "<plan-digest>"
```

Each `--confirm` command above runs with the controller running. If a command is refused because it holds the controller's lock, stop the container and run it in a one-off container, as in [Repositories after setup](#repositories-after-setup). A refusal for a key bound to another host, or a plan digest that no longer matches, reads as in [If something is refused](security-assessments.md#if-something-is-refused).

Once a plan you confirmed carries an assessment step, you can read and change its runs. The commands (`assessments runs`, `retry`, `waive`, `stop` and `task cancel`) are the ones in [See where a step stands](security-assessments.md#see-where-a-step-stands), run with the same `docker compose ... exec forgecommand forgecommand-entrypoint` prefix as above.

### Skills

A starter skill is a folder of written instructions that ForgeCommand ships and that an agent is given along with a task; all three are off until an administrator turns one on. [Turn the starter skills on and off](skills.md) says what each one is and what turning one on means. This section covers only the commands in a container: each runs through `docker compose exec`, as a program that talks to the controller's own files, so it needs no sign-in. Every change shows a plan and a digest first, and waits for you to run the same command again with that digest.

Ask for the plan of a starter for every project. `--json` is an option of the whole program, so it comes before `skill`. It prints the plan as data, with the whole digest in `precondition_digest`. The plan writes nothing and ends with status 4, which here means "waiting for your confirmation":

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint --json skill add-starter careful-change --target deployment --plan
```

Read the plan, then run the same command with `--confirm` and the digest:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint skill add-starter careful-change --target deployment --confirm "<plan-digest>"
```

To give a starter to one project only, name a registered repository. List the ids first, as in [Repositories after setup](#repositories-after-setup), then plan and confirm the same way:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint repo list
```

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint --json skill add-starter write-tests --target "project:<project-id>" --plan
```

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint skill add-starter write-tests --target "project:<project-id>" --confirm "<plan-digest>"
```

Check that a starter is on. It is now an ordinary skill in the list; the second command shows its assignment and the first lines of its instructions:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint skill list
```

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint skill inspect careful-change
```

While a starter is on, list its fixtures. Running one asks an agent, through a model you have set up, to do the fixture's task, so it needs a real model endpoint and is left to you; see [Run a starter's fixture](skills.md#run-a-starters-fixture) for what a pass shows. Use the id of a model from `models list`:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint skill fixtures careful-change
```

```bash not-tested=needs-model-endpoint
docker compose exec forgecommand forgecommand-entrypoint skill fixture-run careful-change --endpoint "<endpoint-id>" --reason "<reason>"
```

Turn a starter off. This records that it is not to be used and deletes nothing:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint --json skill disable careful-change --plan
```

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint skill disable careful-change --confirm "<plan-digest>"
```

Remove a starter so that it is offered again. A skill that is still given to someone cannot be removed, so take it back first with the target you gave when you turned it on, then remove it. The remove plan has its own digest:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint --json skill unassign careful-change --to deployment --plan
```

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint skill unassign careful-change --to deployment --confirm "<plan-digest>"
```

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint --json skill remove careful-change --plan
```

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint skill remove careful-change --confirm "<new-digest>"
```

A skill goes to work on this machine, or to a managed machine that reports skills; [Skills on another machine](skills.md#skills-on-another-machine) says what happens to the rest. If a command is refused because it holds the controller's lock, stop the container and run it in a one-off container, as in [Repositories after setup](#repositories-after-setup).

### Emergency stop

An emergency stop makes the controller take no work and keeps the evidence. It is audited. Set it when something is going wrong and you want the controller to stop dispatching at once:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint emergency-stop
```

Check that it took effect, then clear it to resume. A reason is required and goes in the history. A restored controller starts emergency-stopped too:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint --json status
docker compose exec forgecommand forgecommand-entrypoint clear-emergency-stop --reason "Checked, safe to resume"
```

### Emergency sign-in link

If nobody can sign in any other way, someone who can run a command in the controller's container can issue a one-time emergency sign-in link. The command does not need the emergency passphrase and does not change it. Set `DASHBOARD_ADDRESS` to the address your browser uses for the dashboard, with its scheme (for example `https://forgecommand.example.test`); it must be an address the controller was set up to serve, or its own loopback address. `-T` is needed because the command has no terminal, and `--yes` skips the question it would otherwise ask:

```bash not-tested=needs-docker
docker compose exec -T forgecommand forgecommand-entrypoint admin emergency link --yes --origin "$DASHBOARD_ADDRESS"
```

See [What only the command line does](administer-from-the-cli.md#what-only-the-command-line-does).

Open the printed link in a browser. It works once and for 10 minutes. The use is recorded and shows a red notice on Status. When you have fixed what locked everyone out, acknowledge it:

```bash not-tested=needs-docker
docker compose exec -T forgecommand forgecommand-entrypoint admin emergency acknowledge --yes
```

[Sign in](sign-in.md#emergency-sign-in) has the details: the limits of the session, what is recorded and how a link can be refused.

### Load your own documents

The Docs page shows Markdown documents from the documents folder, `/var/lib/forgecommand/.runtime/state/docs/` in the container, which is on the state volume. The usual way to add one is the Upload button on the Docs page, which you reach as in [Reach the controller from the host](#7-reach-the-controller-from-the-host); [Load your own documents](read-status.md#load-your-own-documents) describes the page.

To copy a file in instead, make the folder and send the file on standard input, so both are owned by the user the controller runs as. Then load it with a sync, which says how many documents were loaded and names any file with a problem:

```bash not-tested=needs-docker
docker compose exec -T forgecommand sh -c 'mkdir -p /var/lib/forgecommand/.runtime/state/docs && cat > /var/lib/forgecommand/.runtime/state/docs/runbook.md' < runbook.md
docker compose exec forgecommand forgecommand-entrypoint docs sync
```

A backup holds the Markdown files of this folder. It leaves out links, files that are too big or cannot be read, and files whose content looks like a secret, and it lists them in the backup's manifest. `restore.sh apply` puts the included files back.

A different folder, `documents/` (the files attached to requests), is held in a backup made by this release, with `requests/` and `skills/`. A backup made by an older release lacks them. The restore script carries them over from the old volume. A copy you keep outside Docker has to include them ([Copy a backup off the volume](#copy-a-backup-off-the-volume) shows the copy command, with the folder in place of the backup).

The container setup has no second, read-only documents source; that option is in the Kubernetes chart.

## If something goes wrong

- The container exits at once. Read its log with the `logs` command above. A message that the state volume is missing or not writable means the volume is not owned by the container's user; see [The state volume is not writable](#the-state-volume-is-not-writable).
- Docker answers "pull access denied". The image is not on this host. Load it from the bundle ([Load the image from a bundle](#2-load-the-image-from-a-bundle)) or build it, then run `docker compose up -d` again.
- The disk is full ("No space left on device"). Backups pile up in the state volume; see [The disk is full](#the-disk-is-full).
- The wizard stops. Nothing is undone. Run it again with `--resume`, as the wizard says.
- Compose says a port is in use. Another program holds the published port on the host; stop that program, or publish on another port with the settings step (`--port`).
- The log says the authenticated listener is not listening yet. See [The listener is not listening yet](#the-listener-is-not-listening-yet).

### The state volume is not writable

```text
forgecommand: the state volume /var/lib/forgecommand is missing or not writable by uid 10001.
```

The container runs as uid 10001, and the volume is owned by another user. A named volume that Compose creates is owned correctly. To fix one that is not, stop the stack, change the owner as root in a throwaway container, and start again. The volume is `forgecommand_forgecommand-state` unless `.env` sets `FORGECOMMAND_STATE_VOLUME`; `docker volume ls` shows the names:

```bash not-tested=needs-docker
docker compose stop
docker run --rm --user=root --network none --entrypoint chown --volume forgecommand_forgecommand-state:/state "<image-name>" -R 10001:10001 /state
docker compose up -d
```

For a host folder you mounted yourself, run `sudo chown 10001:10001` on it and restart. Do not use `docker compose down --volumes` for this. It deletes both volumes, `forgecommand-state` (the database, accounts, configuration, keys and backups) and `forgecommand-projects` (the project checkouts, so work never pushed to a remote is lost).

### The listener is not listening yet

```text
... INFO forgecommand the authenticated listener at 0.0.0.0:8766 is not listening yet: no way to sign in yet: no active access token, no active account with a password or a setup code, and no sign-in provider. ...
```

The listener starts once some way to sign in exists: an active access token, an active account with a password or an unexpired setup code, or a configured sign-in provider. Issue a token, as in [Reach the controller from the host](#7-reach-the-controller-from-the-host), or create an account and a setup code for it ([Accounts, set-password links and device tokens](#accounts-set-password-links-and-device-tokens)). The running controller opens the listener then, so no restart is needed.

### Checks cannot run in the container

```text
controller-owned required checks are unavailable and will fail closed (path: unavailable): ...
```

The container is running, and the sandbox is not part of its health check, which looks only at the database and the running controller. But `doctor` reports `sandbox.controller_checks: DEGRADED` with path `unavailable`. The container cannot create the check sandbox, so changed work cannot be verified. Checks fail closed and never run without the sandbox.

First read what `doctor` says. Under `sandbox.controller_checks`, `evidence.detail` holds the sandbox tool's own message and `remediation` names the fix:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint doctor --json
```

Then make sure the check-sandbox override is on, through the settings step in [Let the checks run their sandbox](#4-let-the-checks-run-their-sandbox), then start the controller again with `docker compose up -d`. If Docker answers `apparmor profile ... not found`, load the profile on the host first, or run the settings step again with `--apparmor unconfined`, which relaxes only AppArmor.

If `doctor` still says "Can't mount proc" or "No permissions to create a new namespace", the host kernel forbids unprivileged user namespaces. This is the case when `sysctl user.max_user_namespaces` is 0 or `kernel.unprivileged_userns_clone` is 0. Allow them on the host, which is a host-wide security setting, so decide deliberately. Otherwise leave the checks failing closed and run the controller on a host install.

### The disk is full

```text
No space left on device
```

Check what the state volume holds:

```bash not-tested=needs-docker
docker system df -v
```

Backups pile up under `.runtime/backups/`. To remove all of them except the newest, first list what would go. This command removes nothing:

```bash not-tested=needs-docker
docker compose exec forgecommand sh -c ' \
  find /var/lib/forgecommand/.runtime/backups -mindepth 1 -maxdepth 1 -type d \
    -regextype posix-extended -regex ".*/forgecommand-backup_[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{2}-[0-9]{2}-[0-9]{2}(_[0-9]+)?" \
    -exec test -f "{}/manifest.json" ";" -print \
  | sort -V | sed -e "\$!s/^/would remove: /" -e "\$s/^/keeps: /"'
```

It looks only at folders directly inside the backups folder that are named the way `backup create` names them (`forgecommand-backup_YYYY-MM-DD_HH-MM-SS`, sometimes with a number such as `_2` on the end) and that hold a `manifest.json`. Links, folders with other names and an unfinished backup with no `manifest.json` are neither listed nor removed. The date and time in the name decide which backup is newest. With one backup the command prints only its `keeps:` line, and with none it prints nothing.

Removal cannot be undone, and it takes every `would remove:` backup, including ones you made by hand or before an upgrade. Copy any you want to keep off the volume first ([Copy a backup off the volume](#copy-a-backup-off-the-volume)). Then check the backup that stays, with the path from the `keeps:` line in place of `<path-to-backup>`:

```bash not-tested=needs-docker
docker compose exec forgecommand forgecommand-entrypoint backup verify "<path-to-backup>"
```

If it does not verify, stop here. If it does, remove the others:

```bash not-tested=needs-docker
docker compose exec forgecommand sh -c ' \
  find /var/lib/forgecommand/.runtime/backups -mindepth 1 -maxdepth 1 -type d \
    -regextype posix-extended -regex ".*/forgecommand-backup_[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{2}-[0-9]{2}-[0-9]{2}(_[0-9]+)?" \
    -exec test -f "{}/manifest.json" ";" -print \
  | sort -V | head -n -1 | xargs -r -d "\n" rm -rf --'
```

Run the first command again; only the `keeps:` line should be left. A schedule with `--keep` ([Schedule backups](#schedule-backups)) stops the pile from growing.
