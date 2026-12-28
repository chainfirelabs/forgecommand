# Update dependencies on an air-gapped install

An air-gapped install has no network, so nothing on it fetches an update. You do the fetching on a machine that has the network, check what you fetched, carry it across, and then use the same upgrade steps as any install. This page goes through each thing ForgeCommand depends on, in the same steps: check, download, verify, carry across, integrate, confirm and go back. If the install is connected to a network, you do not need this page: use the built-in routes, [Upgrade later](install.md#upgrade-later) for a host install, [Upgrade](install-container.md#upgrade) for a container, and [Upgrade](install-kubernetes.md#upgrade) for Kubernetes.

## Before and after any update

Do these every time, whatever you are updating:

1. Make a backup first, and copy it off the machine. [Make and check a backup](administer-from-the-cli.md#make-and-check-a-backup) shows how to write and check one, and [Copy a backup off the machine](administer-from-the-cli.md#copy-a-backup-off-the-machine) shows how to copy it. An older release refuses a database that a newer release has changed, so the backup is how you go back.
2. Change one thing at a time. If you update the release, the agent tool and the models together and something stops working, you cannot tell which change did it.
3. After each change, ask for the readiness report. It names anything that is not ready and what to do about it:

```bash not-tested=needs-person
forgecommand doctor
```

Where a guide below says a qualification is needed, wait for it to pass before you change the next thing. A tool or model that is not qualified runs no work.

## ForgeCommand and its Python libraries

The Python libraries ForgeCommand uses come inside the release, as hash-pinned files. You do not update them on their own. A new release brings new libraries with it, and the bundle you carry across holds them.

Check. On the connected machine, read the release notes of the new release (`CHANGELOG.md` in its source) and compare its version with the one on the install. This command reads what the install holds, with no database and no network. It prints the version, the release ID, the source commit where the install recorded one (a bundle install does not, and the line says "not recorded"), the version of each library ForgeCommand runs on, and the Python and SQLite versions:

```bash not-tested=needs-person
forgecommand qualification build-identity
```

The install has no `pip`, so there is no `pip list` to run; this command is the way to read the library versions.

Download. On a connected machine, build the bundle for your kind of install from a clean checkout of the new release. [Build an offline bundle](offline-bundle.md#which-bundle-for-which-install) says which bundle is for which install:

- A host install: the install bundle ([Build the install bundle](offline-bundle.md#build-the-install-bundle)).
- A container: the container bundle ([Build the container bundle](offline-bundle.md#build-the-container-bundle)).
- Kubernetes: the container bundle, then the install bundle that carries it ([Build the Kubernetes bundle](offline-bundle.md#build-the-kubernetes-bundle)).

The build prints the digest of the bundle's `SHA256SUMS`. Keep it.

Verify. Send the digest to the air-gapped side through a different channel from the bundle ([Hand over the digest separately](offline-bundle.md#hand-over-the-digest-separately)). The installer checks an install bundle itself when you give it the digest. A container bundle is checked with its own command, run on the target machine before you load anything:

```bash not-tested=needs-release-bundle
python3 scripts/build_offline_bundle.py verify "<path-to-bundle>" --expected-sha256 "<digest>"
```

Carry across. Move the bundle, and a copy of the same source commit, on removable media or your own approved transfer. The installer is not inside the bundle.

Integrate. Use the upgrade route for your install, with the bundle in place of a download:

- Host install: [Upgrade later](install.md#upgrade-later). Step 2 runs `./install.sh --bundle "<path-to-bundle>" --expected-sha256 "<digest>"`, and the wizard then pauses work, upgrades the database and starts the new release.
- Container: [Load the image from a bundle](install-container.md#2-load-the-image-from-a-bundle), then [Upgrade](install-container.md#upgrade). The upgrade runs `sh deploy/compose/upgrade.sh plan --image "<image-name>"` and then `apply` with the digest the plan prints.
- Kubernetes: [Upgrade from a new bundle](install-kubernetes.md#upgrade-from-a-new-bundle). It runs `./install.sh --kubernetes --bundle "<path-to-new-bundle>" --expected-sha256 "<new-digest>"` and the wizard does the pause, plan and Helm upgrade. A release you installed with Helm by hand uses [Upgrade](install-kubernetes.md#upgrade).

Every route pauses new work first and, for a database change, writes its own verified backup before it migrates.

Confirm. Run `forgecommand doctor` and `forgecommand health`. A qualification belongs to the release that ran it, so the controller stays paused after the upgrade and the steps that follow it lead to qualifying the model servers again; work resumes after that. The new release brings a new agent tool only if you carried one across: [qualify it](#the-agent-tool) too if `doctor` says a candidate is waiting.

Go back. Do not run an older release on a database a newer release has changed. Run the older release and restore the backup you made first: [Restore a backup](administer-from-the-cli.md#restore-a-backup) for a host install, [Restore](install-container.md#restore) for a container and [Restore](install-kubernetes.md#restore) for Kubernetes. [If an upgrade stops partway](install.md#if-an-upgrade-stops-partway) says what to do when an upgrade stops in the middle.

## The container image's base and system packages

The container image's Python base and its system packages (Git, bubblewrap, the SSH client and the certificate list) arrive with a new container bundle. You do not update them inside a running container.

The person who builds the bundle chooses two things, both written in the `Dockerfile` at the top of the source:

- The base image is named by digest, in the `PYTHON_IMAGE` line near the top. A digest cannot move, so a rebuild uses the same base. To adopt a newer base, pull the current `python:3.12-slim` on the connected machine, test it, replace the digest and note its Python version next to it. The build never pulls images, so pull the exact reference first ([Build the container bundle](offline-bundle.md#build-the-container-bundle)).
- The system packages come from a dated Debian snapshot, in the `DEBIAN_SNAPSHOT` line. A later build asks for the same package versions. To adopt newer packages, change the date, test, and record it. The comments above that line say how, and what to do if the build cannot reach the snapshot address.

After that, build the container bundle and carry it across as in [ForgeCommand and its Python libraries](#forgecommand-and-its-python-libraries). The air-gapped side sees one new bundle: the base and the packages are part of its image.

## The agent tool

The agent tool is not in any bundle. It is one self-contained program file, and ForgeCommand keeps its own copy of each one it has qualified. Work runs only from a qualified copy, so a new file never runs work until you qualify and activate it.

Check. On a connected machine, find the version you want from where you got the agent tool. On the install, `forgecommand agent-tool status` shows the tool in use and any candidate.

Download and verify. Download the program file on the connected machine, and check it the way its maker says (a published hash or signature). Write down its SHA-256:

```bash not-tested=needs-person
sha256sum "<path-to-file>"
```

Carry across. Move the file to the machine that runs ForgeCommand, and check the hash again there with the same command.

Integrate. Put the file at the path the install is set to use, or give its path to the setup wizard when it asks for the agent tool's full path (run `forgecommand setup wizard` again to change that answer). The new file becomes a candidate. Running work is not touched, because each run uses the stored copy it started with:

```bash not-tested=needs-person
forgecommand agent-tool status
```

Qualify. On the dashboard, open Admin, find the Fleet requalification card and press 'Qualify this copy'. Or run this at a terminal:

```bash not-tested=needs-model-endpoint
forgecommand agent-tool qualify
```

Qualifying checks every model with the candidate, pauses new work while it runs, and takes several minutes. It prints the job's ID. Nothing is switched by it.

Activate. When every model passes, a person activates it: press 'Activate' on the same card, or run:

```bash not-tested=needs-model-endpoint
forgecommand agent-tool activate "<job-id>"
```

Until you activate, the stored qualified copy keeps running work. A failed, canceled or declined job changes nothing. If dispatch or workers were paused, run `forgecommand resume` and `forgecommand workers resume`.

Go back. If the new tool is not working out, plan going back to the one before:

```bash not-tested=needs-model-endpoint
forgecommand agent-tool rollback --plan
```

The plan refuses, and says to qualify again, if the earlier records no longer pass. A worker machine has its own agent program: install the qualified tool there yourself, or qualify the one it has with `forgecommand agent-tool qualify --machine "<machine-id>"`. [Qualify, activate and roll back the agent tool](agent-tool.md) has the whole path.

## The models

ForgeCommand does not hold your models. Your model server does, so you carry new model files to the model server through your own channel and put them where your model server reads them. Check, download and verify them the way the model's publisher and your organization require.

Integrate. Once the model server serves the new model, let ForgeCommand see the change. This reads and records nothing:

```bash not-tested=needs-model-endpoint
forgecommand model observe --endpoint "<endpoint-id>"
```

`Nothing changed` means it matches what is recorded. If it shows differences, run `forgecommand model change` with the same endpoint and its reason. It shows the change in words, asks before it records it, requalifies the endpoint, and asks again before it activates the new Fleet version. [Change a model](model-server-changes.md#change-a-model) has the full command and the options.

Confirm. Until the new version is activated, dispatch to that endpoint is refused: the old qualification no longer matches what runs. Nothing else is changed.

Go back. If you decline the activation or the qualification fails, ForgeCommand prints the exact `model change --resume` and `model rollback` commands to run later. Put the old model files back on your model server as well, so the server matches what you roll back to.

If a model change fails, `forgecommand model restore-guide` with the same endpoint lists, from what was recorded, what to put back on the model server before you roll back. It changes nothing. [If a model change fails](model-server-changes.md#if-a-model-change-fails) says what the list covers.

## Host programs: Python, SQLite, Git and bubblewrap

These come from the operating system, not from ForgeCommand. Update them the way your organization updates any system package offline: through its own package mirror or repository, with its own checks and carry-across process. ForgeCommand has no route for it.

Confirm afterward. Ask whether the machine is still ready, then compare the versions with the ones this release was tested with:

```bash not-tested=needs-person
forgecommand doctor --prerequisites
```

[Tested with](install.md#tested-with) lists them. The check sandbox is the one to watch after a change to bubblewrap or the system: the report says if it no longer works. [Allow the check sandbox on Ubuntu](install.md#allow-the-check-sandbox-on-ubuntu-2404-or-later) covers the common cause.

Go back. Put the earlier package back from your mirror, the way your organization does for any package, then run the same check.

## Docker, Kubernetes and Helm

These too come from your own mirror or repository. For a container install, [What you need](install-container.md#1-what-you-need) names what Docker must provide. For Kubernetes, [What you need](install-kubernetes.md#1-what-you-need) names `kubectl`, `helm` and the cluster. The container image does not change when Docker, Kubernetes or Helm changes, so after updating them run `forgecommand doctor` and check that the controller is healthy.

Going back is the organization's own process for that tool. A change to the cluster or to Docker does not change ForgeCommand's database.

An install that can reach a network keeps using the built-in routes linked at the top of this page.

## If something goes wrong

- A bundle check says `does not match the SHA-256 you supplied`, `bundle did NOT verify`, or the installer refuses the bundle. Do not install it. [If something goes wrong](offline-bundle.md#if-something-goes-wrong) lists each message. Copy the bundle again, or rebuild it, and check the digest you were given.
- `forgecommand agent-tool status` says `The agent tool state could not be read, so nothing is claimed about it`, and names the cause. Check the controller database and the agent tool file named in `config/controller.json`, then run it again.
- `forgecommand agent-tool qualify` says `The configured agent tool is the qualified one; there is nothing to qualify.` Nothing was paused or changed. The file you put in place is the one already qualified. Check the path the install uses with `forgecommand agent-tool status`.
- `forgecommand agent-tool qualify` says `A Fleet requalification is already in progress.` Two at once would load the same model servers and record false failures. Watch the running one on the Status page, or cancel it there first.
- `forgecommand agent-tool activate` says `Activating a new agent tool is a person's decision, so it is never answered by a pipe or a script.` Nothing was activated and the job is still waiting. Run it again from a terminal, or use Activate on the dashboard notice.
- `forgecommand agent-tool activate` says `Stopped before an answer, so nothing was activated.` The job is still waiting. Run the command again with the same job ID.
- Work is not started and the step says `No qualified agent tool is recorded for this capability`. ForgeCommand runs only its own stored copy of a tool that passed qualification, never the program named in the configuration. [Qualify and activate](#the-agent-tool) the new tool, then dispatch again.
- `forgecommand agent-tool status` says `There is no earlier activation to roll back to.` There is nothing to go back to, so [qualify](#the-agent-tool) the tool you want instead.
- An upgrade stopped partway. Do not run the older release on a database the newer one changed. [If an upgrade stops partway](install.md#if-an-upgrade-stops-partway) says what to do, and [If a model change fails](model-server-changes.md#if-a-model-change-fails) covers a model.
