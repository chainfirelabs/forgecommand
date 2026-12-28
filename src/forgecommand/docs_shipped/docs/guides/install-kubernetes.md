# Install on Kubernetes

Install the ForgeCommand controller on a Kubernetes cluster, then let the setup wizard configure it in the pod. The guided installer does both; Helm by hand is the alternative. To install for your own user on a machine instead, see [Install ForgeCommand](install.md); for Docker Compose, see [Install in a container](install-container.md).

## Install step by step

Do these eight steps in order to get a running install.

### 1. What you need

The recommended way is the installer's cluster mode, `install.sh --kubernetes` ([the guided install](#2-install-with-the-guided-installer)), which does the steps below for you, asks before it changes the cluster, and never uninstalls a release or deletes a data volume. It is described in [Install from an offline bundle](#4-install-from-an-offline-bundle). The Helm steps after it are for people who install with Helm themselves.

- A cluster, and `kubectl` and `helm` set to the cluster you mean (`kubectl config current-context` names it). [Tested with](install.md#tested-with) lists the versions ForgeCommand was checked on. The chart needs Kubernetes 1.27 or later. Use a cluster that can give the controller a 10 GiB volume that only one pod writes to.
- A storage class backed by local or block storage, such as a cloud block disk, local-path or a CSI block driver formatted ext4 or XFS. NFS, SMB/CIFS and other network filesystems are not supported for the state volume, and there is no fallback. [If the state volume is on unsupported storage](#if-the-state-volume-is-on-unsupported-storage) shows what the pod prints when the storage does not qualify.
- One replica. The controller keeps one SQLite database with one writer, so the chart always runs a single pod. There is no high availability.
- A ForgeCommand source folder, for the chart `deploy/helm/forgecommand`. Run every command below from its top level.
- The controller image, in a registry your cluster can pull from, and its digest. [Build an offline bundle](offline-bundle.md) says where a bundle's digest comes from; [Build and pin the controller image](offline-bundle.md#build-and-pin-the-controller-image) shows how to build an image and read its digest. A digest can be pinned only for an image the nodes pull from a registry. An image brought into a `kind` cluster with `kind load` cannot be pinned; leave the digest unset, which rules out the Job fallback in [Run controller checks in the cluster](#run-controller-checks-in-the-cluster).
- An agent command-line tool, as one self-contained program file on your machine. The wizard asks for it and qualifies it.
- A model server that is already running, which the pod can reach. In the pod, `127.0.0.1` is the pod itself, so give the address of the machine that runs the server as the cluster reaches it.

Choose the namespace once, and use it in every command below:

```bash not-tested=needs-kubernetes
export NAMESPACE="<namespace-name>"
```

### 2. Install with the guided installer

Run the installer's cluster mode from the ForgeCommand source folder, on the machine whose `kubectl` points at the cluster, as your own user. It installs the setup program into its own private folder, then starts `forgecommand setup kubernetes`, which asks its questions at your terminal and asks before it changes the cluster. The command is `./install.sh --kubernetes` and it takes no options after `--`. When the release is ready the wizard opens the pod's own setup wizard at your terminal; if you stop, run the same command again to continue. To install from an offline bundle instead, see [Install from an offline bundle](#4-install-from-an-offline-bundle). To run each step yourself, use [Helm by hand](#3-install-with-helm-by-hand).

### 3. Install with Helm by hand

The minimal install keeps the controller's listener off, cloud off and the controller in SHADOW mode. Nothing is reachable from outside the cluster. `--wait` makes Helm return when the pod is ready, or report that it is not after ten minutes:

```bash not-tested=needs-kubernetes
helm install forgecommand ./deploy/helm/forgecommand --namespace "$NAMESPACE" --create-namespace --set "image.repository=<image-repository>" --set "image.tag=<image-tag>" --set "image.digest=sha256:<digest>" --wait --timeout 10m
```

Pin the image by digest, as above: a tag can move. If the pod does not become ready, read why with the commands in [If something goes wrong](#if-something-goes-wrong). The chart's other choices are set with `--set` or a values file, which this page does not cover. The authenticated listener is in [Sign in through an identity provider](#sign-in-through-an-identity-provider), the backup CronJob in [Schedule a backup](#schedule-a-backup) and a second documents source in [Load your own documents](#load-your-own-documents). Credential Secrets are in [Give the pod credential Secrets](#3a-give-the-pod-credential-secrets).

### 3a. Give the pod credential Secrets

Skip this unless you register an endpoint that needs a credential profile. The chart never creates the Secret. Create it yourself, in the release's namespace, from the profile files on your machine:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" create secret generic forgecommand-github --from-file="<path-to-file>"
```

Then name the Secret in the release. `credentials[].name` becomes a folder name, and the chart mounts the Secret read-only under `/var/run/secrets/forgecommand/credentials/<name>` in the controller container, with mode 0400. `credentials[].existingSecret` must match the Secret's name exactly. Keep the other values the release already has:

```bash not-tested=needs-kubernetes
helm upgrade forgecommand ./deploy/helm/forgecommand --namespace "$NAMESPACE" --reuse-values --set 'credentials[0].name=github' --set 'credentials[0].existingSecret=forgecommand-github' --wait --timeout 10m
```

To install with the credential in one step, add the two `--set` options to the `helm install` command above. The pod does not start while a named Secret does not exist, so create the Secret first.

### 3b. Trust a private certificate authority

Skip this unless a model, identity or document endpoint uses a certificate from a private authority, which the controller pod cannot verify by default. Put the authority's public certificate, as PEM text, in a Secret in the release namespace: `kubectl -n "$NAMESPACE" create secret generic private-ca --from-file=ca.crt=./private-ca.pem`. Then name the Secret in the release (`<secret-name>` is `private-ca` above), keeping the other values the release already has:

```bash not-tested=needs-kubernetes
helm upgrade forgecommand ./deploy/helm/forgecommand --namespace "$NAMESPACE" --reuse-values --set trust.extraCertificates.existingSecret="<secret-name>"
```

The chart never creates the Secret, and the setting is off until you give it. The certificate is read from the entry named `ca.crt` unless you set `trust.extraCertificates.key`.

The controller then trusts the authorities the image carries and this one as well, never only this one. If the Secret key holds no PEM certificate (no `BEGIN CERTIFICATE` line), the pod stays in `Init:Error`, and `kubectl -n "$NAMESPACE" logs forgecommand-0 -c trust-bundle` says why. A later `helm upgrade` does not replace a pod stuck there. After you fix the Secret or unset the value, delete the pod with `kubectl -n "$NAMESPACE" delete pod forgecommand-0` and the StatefulSet makes a new one.

### 4. Install from an offline bundle

Use this when the machine that runs `kubectl` and `helm` has no network, or when you want the installer to check the image and the chart before anything reaches the cluster. You need a Kubernetes bundle: an install bundle that also carries the controller image and the chart. [Build an offline bundle](offline-bundle.md#build-the-kubernetes-bundle) says how it is built and where its digest comes from. A bundle without the image and the chart is refused. Run the installer from a copy of the same source commit, on the machine whose `kubectl` points at the cluster, as your own user. `install.sh --kubernetes` takes no options after `--`; it starts `forgecommand setup kubernetes` itself, so the questions below are asked at your terminal:

```bash not-tested=needs-kubernetes
./install.sh --kubernetes --bundle "<path-to-bundle>" --expected-sha256 "<digest>"
```

The installer checks the bundle against the digest, copies the image and the chart to a private folder, checks the copies again, installs the wizard's own program offline and starts the wizard. Nothing in your cluster has changed yet. The questions are asked at your terminal; the installer cannot take an answers file. The wizard uses your current `kubectl` context. If there is none, it stops and says so: choose one with `kubectl config use-context NAME`, or pass `--context NAME` to `forgecommand setup kubernetes`. `--kubeconfig FILE` and `--namespace NAME` choose the kubeconfig file and the namespace the same way. Before it installs or upgrades anything it asks the cluster for its default storage class and says which class the data volumes use. If the cluster has no single default, it lists the classes and asks you to choose one. The wizard asks, in order:

1. The namespace.
2. Whether to use this cluster (type `yes`).
3. Where the model server runs (`none` is the default).
4. How checks are isolated (`pod-profile` is the default).
5. On `kind`, whether to load the image into the cluster.
6. Whether to create the namespace.
7. On `kind`, whether to put the check profile on the node.
8. Finally, "Install it?".

Before the last question it shows the settings and the exact `helm` command. The controller listener stays off, cloud stays off and the controller starts in SHADOW mode.

- On a `kind` cluster the wizard loads the bundle's image into the cluster and says that nothing is pushed anywhere.
- On any other cluster push the bundle's image to a registry your cluster can pull from, yourself, and give the wizard the pushed reference. It refuses an image whose digest is not the bundle's.

The pod's own setup wizard then opens at your terminal, as in [the guided install](#2-install-with-the-guided-installer); [Run the setup wizard](#6-run-the-setup-wizard) says more about it. If the pod's wizard stops before setup is complete, for example because it needs something from your machine, the wizard on your machine prints "Not complete" and the command to continue, `forgecommand setup kubernetes --resume`. Run it with the full path of the wizard's own command, which lives in the installer's private folder (`${XDG_DATA_HOME:-~/.local/share}/forgecommand-kubernetes/<release>/venv/bin/forgecommand`; the installer printed the full path) and is not on your `PATH`. It does what the pod asked of your machine, if anything, and opens the pod's wizard again. To check the pod yourself, set `NAMESPACE` to the namespace you gave and follow [Check the install](#7-check-the-install).

If the wizard stops for any other reason, run the same `install.sh --kubernetes` command again. It continues and checks every step again; when everything is already done it changes nothing.

### 5. Check that it is running

The chart names its objects after its full name. If the release name contains `forgecommand`, as in the commands here, the full name is the release name, so the pod is `forgecommand-0`. Otherwise the chart adds `-forgecommand` to the release name: a release named `prod` runs the pod `prod-forgecommand-0`. Setting `fullnameOverride` replaces the full name. Check that the pod is ready:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" get pod
```

The pod shows `1/1` under READY and `Running` under STATUS. Then ask the controller itself:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint health --probe --require-controller
```

The pod runs three probes, and each calls `forgecommand health --probe --require-controller`. The startup probe checks every 10 seconds and gives up after 30 failures, about 5 minutes. Once it has passed, the readiness probe checks every 15 seconds and marks the pod not ready after 3 failures, and the liveness probe checks every 30 seconds and restarts the container after 5 failures. The chart values `probes.startup`, `probes.readiness` and `probes.liveness` set these timings.

### 6. Run the setup wizard

The wizard takes a new install to Complete: repository, model server, qualification and jobs, one question at a time. Run it in the pod. It needs a real terminal, so the command has `-it`:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec -it forgecommand-0 -- forgecommand-entrypoint setup wizard --plain
```

[Set up with the wizard](setup-wizard.md) says what each step asks. When a step needs something from your machine, such as the agent program or a repository, the wizard says "Needs you", stops at that step and prints a command to run on your machine. [What each "Needs you" stop does](#6a-what-each-needs-you-stop-does) says what that command does. After each one, continue where the wizard stopped:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec -it forgecommand-0 -- forgecommand-entrypoint setup wizard --plain --resume
```

`--resume` continues the record the first run saved when it stopped. Use it only after the wizard has stopped once: in a pod that has never run the wizard there is no record, and `--resume` refuses with "There is no earlier setup record". Repeat until the wizard says Complete. Every run checks every step from the start; nothing is taken from the earlier run.

### 6a. What each "Needs you" stop does

When a step needs something from your machine, the pod's wizard says "Needs you: this change has to be made from your machine", stops at that step and prints `forgecommand setup kubernetes --resume`. Run that command on your machine. It asks for your yes, does the one thing, and at a terminal opens the pod's wizard again with `--resume`, so it continues from the saved record. Three things can stop it this way.

The agent program. The wizard asks for a file on your machine and shows the program's name, its size and its SHA-256. It warns that the controller will run this program as the agent tool, so continue only if you trust it. The wizard only reads your file and sends it to the pod's own storage. The pod checks the size and the SHA-256, and replaces an earlier program only if both match. The program is kept at `/var/lib/forgecommand/agent-program/agent` on the data volume, so it survives deleting and restarting the pod. This stores the program and does not show that the agent can run; in some clusters the agent cannot start at all.

A repository. The wizard asks for a clean checkout on your machine and copies its history into the pod as a Git bundle. It only reads your repository. The controller is stopped for a few minutes while the copy is checked, then started again. The wizard shows each command first: `kubectl scale statefulset/forgecommand --replicas=0`, a short-lived importer pod, then `--replicas=1` and `kubectl rollout status`. It then shows what it would register (the repository id, its remote and its visibility) and registers it only after your yes. The importer pod never holds a credential, and the registered repository stays on the projects volume across restarts.

If the checkout has changes that are not committed, or files Git does not track, the wizard refuses before it stops anything, because only committed work is copied. Commit or set aside the changes, then choose retry. Back in the pod the wizard asks "Keep it, or change it?"; keep it.

A restart of the controller pod. When a change needs one, the wizard shows two commands and runs them after your yes: `kubectl rollout restart statefulset/forgecommand -n <namespace>`, then `kubectl rollout status statefulset/forgecommand -n <namespace> --timeout=10m`. Both data volumes are kept.

### 6b. Let machines outside the cluster connect

When the wizard asks where the model server runs, `none` is the default and leaves the controller not listening for machines. Both other answers ask for the names or addresses machines use to reach the controller, one to sixteen, separated by commas. Answer `this-network` for a machine on your network that is not part of the cluster. The wizard also asks for a port on every node that machines connect to (Kubernetes' usual range is 30000-32767, and it suggests 30943), and it publishes the worker port as a NodePort. Use a port the cluster allows and your network lets through. Answer `elsewhere` for a machine outside your network: the wizard publishes the worker port as a LoadBalancer and asks for no port. Machines connect over mutual TLS 1.3 with a certificate the controller issued; [Add machines and look after certificates](machines.md) says how to enroll one.

### 7. Check the install

Check the controller's health, status and readiness checks from inside the pod. A new install reads rollout mode `SHADOW`. `doctor` ends with `readiness: blocked` and exit status 1 until the setup is complete; that is expected on a new install:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint --json status
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint doctor
```

`doctor` also says how required checks run in your cluster (`sandbox.controller_checks`) and what to do when they cannot; [Run controller checks in the cluster](#run-controller-checks-in-the-cluster) explains the two ways.

### 8. Open the dashboard

The dashboard listens on the pod's loopback only. Reach it from your machine with a port-forward, which stays in the foreground until you press Ctrl+C:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" port-forward pod/forgecommand-0 8765:8765
```

Then open `http://127.0.0.1:8765` in a browser. To reach the controller from another machine through the authenticated listener, with a token, see [Sign in through an identity provider](#sign-in-through-an-identity-provider), which turns the listener on, issues the token and gives the port-forward command.

## Upgrade

An upgrade moves the release to a newer image. A release made by the setup wizard is upgraded with the wizard ([Upgrade from a new bundle](#upgrade-from-a-new-bundle)), not with these commands. The newer image may change the database layout, so the upgrade has four parts:

- Make a backup (see [Back up](#back-up)).
- Pause and drain the controller.
- Plan the change with the new image while the controller is stopped.
- Upgrade the release with the plan's digest.
- Check that it is healthy.

The plan has to be made with the new image and while the controller is stopped, so the database cannot change between the plan and the upgrade.

First pause the controller and stop it taking new work. An upgrade that changes the database layout is applied only to a controller that was paused and drained before it stopped, so that no running work is cut off. The pause and the drain are kept in the database, so they stay in force while the pod is replaced:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint pause
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint workers drain
```

Then wait until no worker is running work. Run this again until `active_worker_count` is `0` (running work is not interrupted; `paused` and `workers_drain` should both say `true`):

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint --json status
```

Stop the controller. Scaling to zero keeps the volume and its data:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" scale statefulset/forgecommand --replicas=0
kubectl -n "$NAMESPACE" wait --for=delete pod/forgecommand-0 --timeout=120s
```

Plan the change with the new image. This short-lived pod mounts the state volume where the controller keeps its data and prints the plan. It is removed when it ends, and it changes nothing. The arguments after `--` are the ones the image's program receives:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" run upgrade-planner --image="<image-repository>@sha256:<digest>" --image-pull-policy=IfNotPresent --rm -i --restart=Never --override-type=strategic --overrides='{"spec": {"securityContext": {"fsGroup": 10001}, "volumes": [{"name": "state", "persistentVolumeClaim": {"claimName": "state-forgecommand-0"}}], "containers": [{"name": "upgrade-planner", "volumeMounts": [{"mountPath": "/var/lib/forgecommand", "name": "state"}]}]}}' -- --json upgrade plan
```

The plan is JSON, because `--json` comes before `upgrade`. Its `status` says `UPGRADE_REQUIRED` when the database must change, or `UP_TO_DATE` when it does not; with `UP_TO_DATE` leave out the plan digest below. Write down the `plan_digest` value: the upgrade is refused without it.

Upgrade the release with the new image's digest and the plan digest. Pass the same `--set` options as at install, so the release keeps its settings. `helm upgrade` also sets the controller back to one pod:

```bash not-tested=needs-kubernetes
helm upgrade forgecommand ./deploy/helm/forgecommand --namespace "$NAMESPACE" --set "image.repository=<image-repository>" --set "image.tag=<image-tag>" --set "image.digest=sha256:<digest>" --set "migration.planDigest=<plan-digest>" --wait --timeout 10m
```

The new pod writes a verified backup and applies the change before the controller starts. Without the right plan digest it refuses, and the pod does not become ready. Check that it is healthy:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" rollout status statefulset/forgecommand --timeout=5m
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint health --probe --require-controller
```

The upgraded controller starts with the pause and the drain still set. Allow work again once health is `ok`:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint resume
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint workers resume
```

If the pod's `migrate` log says "The controller is not quiesced", the controller was not paused and drained first. Nothing was backed up or changed, but the old pod is already gone. Fix it with `helm rollback forgecommand --namespace "$NAMESPACE"` (safe here, because no migration ran). Then delete the stuck pod, which the rollback does not replace (`kubectl -n "$NAMESPACE" delete pod forgecommand-0`), wait for the new one to be ready, pause and drain as above, then plan and upgrade again. Only if no work is running and the controller cannot be started to pause it, add `--set migration.forceQuiesce=true` to the `helm upgrade`: that skips the check and can cut off running work.

Going back to the previous image is safe only when the database was not migrated. A refusal in the `migrate` log that ends `Nothing was changed.` (a missing or wrong plan digest, a controller that was not paused and drained, too little free space) means it was not. Then run `helm upgrade` again with the previous image values and an empty plan digest (`--set "migration.planDigest="`), and if the pod stays in `Init:Error`, delete it with `kubectl -n "$NAMESPACE" delete pod forgecommand-0`. Do not start the previous image on the volume if the log says the application backup `was written before the upgrade`, says that `the post-upgrade check failed`, shows `Status: APPLIED`, or if you cannot tell. If the log says the database is `newer than this release`, the image is older than the database: use the release that wrote it, or restore the pre-upgrade backup as below.

If the upgrade fails for another reason, do not run `helm rollback`. It puts the older image back, but it does not put the database back, and the older image cannot read a database the newer one has already changed, so its pod would fail to start. Instead, restore the backup the upgrade wrote onto a fresh volume and install a new release on it, as in [Restore](#restore).

## Upgrade from a new bundle

If you installed from a bundle (see [Install from an offline bundle](#4-install-from-an-offline-bundle)), upgrade with a new bundle for the new version. Build it as in [Build an offline bundle](offline-bundle.md#build-the-kubernetes-bundle), carry it over with its digest, and run the installer again with it:

```bash not-tested=needs-kubernetes
./install.sh --kubernetes --bundle "<path-to-new-bundle>" --expected-sha256 "<new-digest>"
```

The wizard reads the saved settings of your release and compares the image it runs with the new bundle's. If the two digests are the same, it offers nothing and changes nothing, so running the command again with the bundle you installed from is safe. If they differ, it shows both digests and loads the image on `kind` (or asks for the pushed reference elsewhere). It then asks once before it touches the running controller, and shows the exact commands. On a yes it pauses the controller and stops it taking new work, stops it (the data volume is kept), and runs the new image's `forgecommand upgrade plan` in a short-lived pod that only reads the state volume. That pod is always removed again, and if anything fails before the upgrade starts the controller is started again.

The wizard shows the plan: the schema the database is at, the schema the new image needs, and that the chart's upgrade step writes a verified backup before it migrates. When a migration is pending it passes the plan's digest to the chart as `migration.planDigest` for this one upgrade, so the chart's upgrade step can apply exactly that plan. When the database is already current, or there is no database yet, no digest is needed. The digest is never saved to the wizard's settings file, so a later run or reconfigure starts from the same settings as before.

The wizard then shows the new settings and the `helm upgrade` command and asks to upgrade the release to the new digest (type `yes`). Answering no after the plan leaves the release as it was and starts the controller again. The wizard waits for the pod to be ready; then check it as in [Check the install](#7-check-the-install).

The controller was paused and drained for the plan. After a successful upgrade, and after a no or a failure before Helm ran (when the controller is started again on the image it ran before), the wizard allows work again itself and says "Work is allowed again."

If the controller refuses, the wizard says which command failed and prints it (`forgecommand resume` and `forgecommand workers resume` inside the pod, as full `kubectl exec` commands) to run yourself. After a failed Helm upgrade and its rollback the controller stays paused, which is the safe state; allow work again with the same commands once you have checked the pod.

Make a backup first ([Back up](#back-up)). If the upgrade fails the wizard rolls the release back to the chart revision it recorded, and says what it did to the controller. A rollback restores the chart revision, not the data. If the upgrade's migration step already ran, the older image cannot read the changed database and its pod will not become ready (the wizard names the step's log and the restore for that case). To go back, restore the backup as in [Restore](#restore), as [Upgrade](#upgrade) says.

Options you set on the release with Helm (the listener, the backup schedule, a second documents folder) are kept. Before it touches anything the wizard compares the release's values with its saved settings, lists the options you added and says they are kept. They go in a separate private file, passed as a second `-f` after the wizard's own, and never into the saved settings.

If you changed a value the wizard chose itself, for example the worker port or the image, it changes nothing. It names each such value and prints the `helm upgrade --reuse-values -f` command that puts the release back to the wizard's values while keeping your other options. Run it, then run the wizard again. The same check runs before a reconfigure and before the repair of a failed release. This path upgrades only a release the wizard made; for a release you installed with Helm by hand, use [Upgrade](#upgrade).

## Back up

Write a backup with the configuration included, then check it (`backup create` prints any file it left out, for example one that holds a secret; those are not in the backup). `backup create` prints, in JSON, the backup's folder (`backup`), its manifest digest (`manifest_sha256`, which proves every file in the backup) and its database digest (`database_sha256`, which proves the database only). Write them down, and keep the digests somewhere other than the cluster, because a restore needs one of them. Give the whole folder, as printed, to `backup verify`:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint --json backup create --include-config
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint backup verify "<path-to-file>"
```

The backup stays in the pod's state volume, so it is lost with the volume. Copy it out of the cluster, as in the next section, and set up the scheduled backup after that.

## Copy a backup off the cluster

A backup on the cluster's own volume is not a safeguard against losing the cluster or the volume. Copy it to your machine. Set the backup's folder once, as the folder `backup create` printed, without the leading `/var/lib/forgecommand/` (it begins `.runtime/backups/`), and use it in every command below:

```bash not-tested=needs-kubernetes
export BACKUP_PATH="<path-to-backup>"
```

Then copy it. This runs on your machine:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" cp "forgecommand-0:/var/lib/forgecommand/$BACKUP_PATH" ./state-backup
```

Keep the copy, and the digests you wrote down, somewhere other than the cluster.

## Schedule a backup

The chart can write a backup on a schedule, as a CronJob. It is off at install. Turn it on with `helm upgrade --reuse-values` and only the new `--set` options, which keeps every other setting of the release. The schedule is the usual five-field cron form; this one is 03:17 every day, which is also the chart's default:

```bash not-tested=needs-kubernetes
helm upgrade forgecommand ./deploy/helm/forgecommand --namespace "$NAMESPACE" --reuse-values --set "backup.enabled=true" --set "backup.schedule=17 3 * * *" --wait --timeout 10m
```

The setup wizard keeps these options when it next upgrades or reconfigures the release. It refuses, and prints the command that puts the release back, if you changed by hand a value it chose itself.

Each run writes a verified backup with the configuration included, and the volume keeps backups under its `.runtime/backups` folder. These stay on the same volume, so they are not disaster recovery: copy them off the cluster regularly, as in [Copy a backup off the cluster](#copy-a-backup-off-the-cluster).

## Restore

A restore puts a verified backup onto a new, empty volume and starts a new release on it. It never changes the old volume. You need the backup's folder (`BACKUP_PATH`, as set in [Copy a backup off the cluster](#copy-a-backup-off-the-cluster)) and the manifest digest you wrote down when you made it (the database digest also works, with one more question; see step 3). The release is named `forgecommand`, its pod `forgecommand-0` and its state volume `state-forgecommand-0`; change the names if yours differ.

One command does the whole restore (`example-namespace` is your namespace, `<path-to-backup>` is the backup's folder inside the old volume, `BACKUP_PATH` in [Copy a backup off the cluster](#copy-a-backup-off-the-cluster); `<digest>` is the manifest digest you recorded, `manifest_sha256`). It uses your own `kubectl` and `helm` and never changes your kubeconfig. Each step shows exactly what it will run and waits for your yes:

```bash not-tested=needs-kubernetes
forgecommand setup kubernetes restore --namespace example-namespace --backup-path "<path-to-backup>" --expected-sha256 "<digest>"
```

The release names default to `forgecommand` (the old one) and `forgecommand-restored` (the new one); change them with `--release` and `--new-release`. The steps, in this order:

1. Stop the old controller (scale it to zero and wait for its pod to go) before anything is copied. The old volume can only be mounted by one pod at a time, and this keeps it from changing.
2. Create the restored claim, `state-forgecommand-restored-0`, as large as the old one and on the same storage class. It stays `Pending` until a pod uses it on a storage class that binds late. A claim of that name that this command did not make is never used.
3. Plan the restore in a short-lived pod that mounts the old volume read-only. It shows `plan_digest`, `manifest_sha256` and `database_sha256` and stops unless the digest you gave with `--expected-sha256` equals one of the two. The restore Job cannot check the backup's authentication code, so your recorded digest is the only check that this is the backup you made. Keep that digest somewhere other than the cluster. The manifest digest proves every file. The database digest proves only the database: when the backup also holds configuration or documents, the step lists each of them (and the programs and endpoints `config/controller.json` would set) and asks whether to restore them too. Say no and nothing is restored; run the command again with the manifest digest instead.
4. Run the restore Job. Only the chart's restore Job is rendered and applied; the old release is not upgraded, so the old controller stays at zero for the whole restore.
5. Copy what a backup never holds from the old volume. That is the machine authority, the credential key, sign-in secret files, the backup key, folder copies, earlier backups, the saved settings copies and the agent program, and `config/` when the restore wrote none. A backup made by this release holds the request records (`requests`), the attached files (`documents`) and the skill packages (`skills`), and the restore writes them, so this step keeps them as restored. A backup from an older release holds none of the three, so this step copies them from the old volume. A file the restore wrote is never overwritten. If neither side has `config/controller.json` it stops and says so; a `config/` file in the old volume that was not copied is listed, so you can copy it by hand.
6. Install the restored release with restore and backup off, the same settings as the old release (read from it) and the old project checkouts (`projects.existingClaim`). When the old release was made by `forgecommand setup kubernetes`, the restored one is installed in that setup's own form and then handed to it (see below).
7. Check it: the pod is ready, `forgecommand-entrypoint --json status` answers, and the machine authority folder and the credential key are private. The restored controller starts emergency-stopped: it is ready but takes no work. The command prints the line that clears the stop (`kubectl exec forgecommand-restored-0 -- forgecommand-entrypoint clear-emergency-stop --reason "Restore complete"`); run it when you have looked at the restored data.
8. Uninstall the old release, a last step with its own yes. The old state claim `state-forgecommand-0` is kept; it names the command that deletes it, which you run yourself, once you are sure. If you say no, the old release stays at zero replicas, and it must stay there: both releases use the same project checkouts and two controllers must never work on them at once. Any `helm upgrade forgecommand` sets it back to one pod, so stop it again after one.

If it stops, run the same command with `--resume`: every step is checked again against the cluster and the run goes on at the first one that is not done. With `--answers FILE` and no prompts, the file needs `true` for each step's confirmation (`restore-stop-old`, `restore-claim`, `restore-plan`, `restore-run`, `restore-copy`, `restore-install`, `restore-uninstall-old`); without `restore-uninstall-old` the run ends before the uninstall and leaves the old release at zero. With the database digest and a backup that holds configuration or documents, the file also needs `"inputs": {"restore-plan": {"accept_unverified_config": true}}`. Without it the run stops at the plan step and names the command to run at a terminal, where you can read those files first.

A backup does not hold your repository checkouts, only their ids and paths, and the new release keeps the project claim. In the same cluster your checkouts are therefore as they were. In a new cluster, where the project claim is empty, the restore plan lists each one under `missing_repository_paths`: clone each again from its remote at the same path, as in [Repositories after setup](#repositories-after-setup). Work that was never pushed to the remote is not in the backup and is lost, so push before you back up.

Backups are off on the restored release. Run `forgecommand setup kubernetes` again and it manages the restored release (rerun, `--resume`, image upgrade, repair) as it did the old one; it does not offer a fresh install of `forgecommand` beside it.

This handover happens when the old release was made by `forgecommand setup kubernetes` and its settings are still the ones that setup wrote. The restore records it in the setup state folder (`--setup-state-root DIR` if that is not the default one) and keeps the previous record and settings there as `release-stamp.json.before-restore` and `values.yaml.before-restore`. If it says it did not hand the release over, change the restored release with `helm upgrade forgecommand-restored` by hand, and turn backups back on as in [Schedule a backup](#schedule-a-backup), naming `forgecommand-restored`.

### By hand (expert)

The same restore without the command, one step at a time. Use it only if the command cannot run in your environment.

The restore Job runs in its own pod, which does not hold the key that signs backups, so it cannot check the backup's authentication code. It therefore asks for the manifest digest (or the database digest) you recorded when you made the backup, and refuses a backup whose digests differ. Keep that digest somewhere other than the cluster; it is the only check that this is the backup you made. If you checked the backup another way, the chart also accepts `restore.acceptUnauthenticated=true` in its place; use it only then. The chart needs one of the two.

Stop the controller. The old volume can only be mounted by one pod at a time, and this keeps it from changing while you copy it:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" scale statefulset/forgecommand --replicas=0
kubectl -n "$NAMESPACE" wait --for=delete pod/forgecommand-0 --timeout=5m
```

Create the new, empty volume claim. Its name must be `state-forgecommand-restored-0`: the new release below is called `forgecommand-restored`, and a release uses the claim of that name if it already exists. Make it at least as large as the old one (10Gi unless you changed `persistence.size`) and use the same storage class:

```bash not-tested=needs-kubernetes
kubectl apply -n "$NAMESPACE" -f - <<'EOF'
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: state-forgecommand-restored-0
spec:
  accessModes:
    - ReadWriteOnce
  resources:
    requests:
      storage: 10Gi
EOF
```

The claim stays `Pending` until a pod uses it, on a storage class that binds late. That is normal.

Plan the restore. This short-lived pod mounts the old volume read-only and the new claim, and prints the plan. The plan names the destination, and the restore Job always restores into the controller's data folder, so mount the new claim there as shown. `--json` is an option of the whole program, so it comes before `restore`:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" run restore-planner --image="<image-repository>@sha256:<digest>" --image-pull-policy=IfNotPresent --rm -i --restart=Never --override-type=strategic --overrides='{"spec": {"securityContext": {"fsGroup": 10001}, "volumes": [{"name": "backup", "persistentVolumeClaim": {"claimName": "state-forgecommand-0", "readOnly": true}}, {"name": "target", "persistentVolumeClaim": {"claimName": "state-forgecommand-restored-0"}}], "containers": [{"name": "restore-planner", "volumeMounts": [{"mountPath": "/backup", "name": "backup", "readOnly": true}, {"mountPath": "/var/lib/forgecommand", "name": "target"}]}]}}' -- --json restore plan --from "/backup/$BACKUP_PATH" --into /var/lib/forgecommand/
```

Read the plan. `plan_digest` is the digest to confirm below; write it down. Check that `manifest_sha256` equals the manifest digest you recorded (or `database_sha256` the database digest), and stop if it does not: this is not the backup you made. With the database digest, read `unverified_files`: the configuration and documents that digest does not prove. `authentication` reads `authenticated: false` here, because this pod has no copy of the backup key; that is expected, and it is why the next step needs your recorded digest. `starts_emergency_stopped` is `true`: the restored controller takes no work until you clear the stop. `copy_by_hand_from_the_old_runtime_directory` lists files that a backup never holds and that you copy in a later step.

Start the restore Job. Give it the old and new claims, the backup's folder, the plan digest and your recorded digest. `<plan-digest>` is the plan's `plan_digest`; `<digest>` in `restore.expectedSha256` is the manifest digest you recorded. If you have only the database digest and `unverified_files` is not empty, the Job refuses to restore unless you add `--set "restore.acceptUnverifiedConfig=true"`; add it only after you have read those files:

```bash not-tested=needs-kubernetes
helm upgrade forgecommand ./deploy/helm/forgecommand --namespace "$NAMESPACE" --set "image.repository=<image-repository>" --set "image.tag=<image-tag>" --set "image.digest=sha256:<digest>" --set "restore.enabled=true" --set "restore.sourceClaim=state-forgecommand-0" --set "restore.targetClaim=state-forgecommand-restored-0" --set "restore.backupPath=$BACKUP_PATH" --set "restore.confirmDigest=<plan-digest>" --set "restore.expectedSha256=<digest>"
```

`helm upgrade` sets the controller back to one pod, so stop it again before the Job needs the old volume. Then wait for the Job and read its log:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" scale statefulset/forgecommand --replicas=0
kubectl -n "$NAMESPACE" wait --for=delete pod/forgecommand-0 --timeout=5m
kubectl -n "$NAMESPACE" wait --for=condition=complete job/forgecommand-restore --timeout=5m
kubectl -n "$NAMESPACE" logs job/forgecommand-restore
```

A backup never holds some files that sit beside the database:

- The machine authority folder (without it every enrolled machine must be enrolled again).
- The web authority folder (`state/web-tls`, when the controller serves https itself).
- The key that decrypts the stored keys and authenticator seeds.
- The identity provider's secret files (`state/oidc`).
- The private certificate authority files (`state/keys`).
- The backup key that authenticates earlier backups.
- The folder-copies folder (and the documents, requests and skills folders, when the backup was made by an older release).
- The earlier backups (`backups`).
- The saved copies that `setup restore controller` and `setup restore repositories` read.
- The agent program the restored configuration points at (`agent-program`, in the state root).

The configuration (`config/`) is carried too when the restore wrote none. A backup made without `--include-config` holds no `config/`, and a new pod started on a volume with no `controller.json` would be given the image's default configuration, with no model servers and no repositories. A file the restore already wrote is never overwritten.

Copy them from the old volume into the new one with a short-lived pod that mounts both. `cp -a` keeps their owner and their private modes, and anything the old volume does not have is skipped. If the pod prints `STOP: neither the backup nor the old volume has config/controller.json`, do not install the new release: copy the old `config/` folder into the new volume, or make a backup with `--include-config` and restore that one:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" run copy-state --image="<image-repository>@sha256:<digest>" --image-pull-policy=IfNotPresent --rm -i --restart=Never --override-type=strategic --overrides='{"spec": {"securityContext": {"fsGroup": 10001}, "volumes": [{"name": "old", "persistentVolumeClaim": {"claimName": "state-forgecommand-0", "readOnly": true}}, {"name": "target", "persistentVolumeClaim": {"claimName": "state-forgecommand-restored-0"}}], "containers": [{"name": "copy-state", "volumeMounts": [{"mountPath": "/old", "name": "old", "readOnly": true}, {"mountPath": "/target", "name": "target"}]}]}}' --command -- sh -c 'set -e; mkdir -p /target/.runtime/state; chmod 0700 /target/.runtime; if [ ! -f /target/config/controller.json ]; then if [ -f /old/config/controller.json ]; then mkdir -p /target/config; for entry in /old/config/* /old/config/.[!.]*; do [ -e "$entry" ] || continue; [ -e "/target/config/$(basename "$entry")" ] && continue; cp -a "$entry" /target/config/; done; echo "carried config/ from the old volume"; else echo "STOP: neither the backup nor the old volume has config/controller.json"; exit 1; fi; fi; for item in .runtime/state/machine-ca .runtime/state/web-tls .runtime/state/credential-key .runtime/state/oidc .runtime/state/keys .runtime/state/backup-hmac.key .runtime/documents .runtime/skills .runtime/requests .runtime/folder-copies .runtime/backups .runtime/setting-change .runtime/endpoint-add .runtime/endpoint-telemetry .runtime/endpoint-upgrade .runtime/endpoint-remove .runtime/model-change .runtime/repo-add agent-program; do if [ -e "/old/$item" ]; then if [ -e "/target/$item" ]; then echo "kept as restored: $item"; else mkdir -p "$(dirname "/target/$item")"; cp -a "/old/$item" "/target/$item"; echo "copied $item"; fi; else echo "not in the old volume: $item"; fi; done'
```

Install a new release on the restored volume, with restore and backup turned off. Pass the same `--set` options as at install, so it keeps the old release's settings. `projects.existingClaim` keeps it on the old project checkouts, which a backup does not hold; for a release named `forgecommand` that claim is `forgecommand-projects` (check with `kubectl -n "$NAMESPACE" get pvc`):

```bash not-tested=needs-kubernetes
helm install forgecommand-restored ./deploy/helm/forgecommand --namespace "$NAMESPACE" --set "image.repository=<image-repository>" --set "image.tag=<image-tag>" --set "image.digest=sha256:<digest>" --set "restore.enabled=false" --set "backup.enabled=false" --set "projects.existingClaim=forgecommand-projects" --wait --timeout 5m
```

Check that the machine authority folder and the key file are still private, as in the old volume. A new install that has enrolled no machine and stored no credential has neither, and the command then reports that they do not exist. Otherwise the folder shows `drwx------` and the file `-rw-------`:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-restored-0 -- ls -ld /var/lib/forgecommand/.runtime/state/machine-ca /var/lib/forgecommand/.runtime/state/credential-key
```

The restored controller starts emergency-stopped: it is ready, but takes no work. Check the restored database and the stop, then clear the stop to resume:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-restored-0 -- forgecommand-entrypoint --json status
kubectl -n "$NAMESPACE" exec forgecommand-restored-0 -- forgecommand-entrypoint clear-emergency-stop --reason "Restore complete"
```

A backup does not hold your repository checkouts, only their ids and paths, and the new release keeps the project claim (`projects.existingClaim`). In the same cluster your checkouts are therefore as they were. In a new cluster, where the project claim is empty, the restore plan lists each one under `missing_repository_paths`: clone each again from its remote at the same path, as in [Repositories after setup](#repositories-after-setup). Work that was never pushed to the remote, such as commits not pushed and changes not committed, is not in the backup and is lost, so push before you back up.

Keep the old release stopped (zero pods) while the restored one runs: both use the same project checkouts, and two controllers must never work on them at once. Any `helm upgrade forgecommand` sets the old controller back to one pod, so stop it again after one. Backups are off on the restored release; turn them back on as in [Schedule a backup](#schedule-a-backup), naming `forgecommand-restored`.

## Uninstall

Uninstall the release. The state volume is kept, so a new release can attach to the same data:

```bash not-tested=needs-kubernetes
helm uninstall forgecommand --namespace "$NAMESPACE"
```

The installer's own folders stay on your machine: the environment in `~/.local/share/forgecommand-kubernetes/<release>` and the copy of the image archive and chart in `~/.local/state/forgecommand-kubernetes/<release>`. Remove them with `rm -rf` and those paths once you no longer need that release.

To delete the state volume too, which deletes the database, your configuration and the credentials the controller holds, delete its claim. This cannot be undone. Make a backup first, and copy it somewhere outside the cluster. Check the claim's name first with `kubectl -n "$NAMESPACE" get pvc`; for a release named `forgecommand` it is `state-forgecommand-0`:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" delete pvc state-forgecommand-0
```

The projects volume is a separate claim, which the chart keeps when the release is removed; this page does not delete it.

## Reference

These sections describe one option each. Use them once the install is running.

### Run controller checks in the cluster

Required checks run candidate code, so ForgeCommand runs them only in isolation. A default restricted pod cannot build the bubblewrap sandbox, so with default values checks fail closed: changed work cannot be verified and cannot be approved. `forgecommand doctor` reports this as `sandbox.controller_checks` with path `unavailable` and names the fix. Two opt-in settings give checks isolation in a cluster. Use the Job fallback unless you know your cluster supports the pod profile.

| | Job fallback | Pod profile |
|---|---|---|
| Value | `verification.jobFallback.enabled=true` | `security.checkSandbox.profile=...` |
| Where a check runs | In its own short-lived Kubernetes Job | In the controller pod, in bubblewrap |
| The cluster needs | A network plugin that enforces NetworkPolicy, and permission to create a Role | Kubernetes 1.33 or later with user-namespace pods, a container runtime that supports them, and the profile file on every node |
| The chart adds | A Role, a RoleBinding, a ServiceAccount, a NetworkPolicy and an API token for the controller container | A Localhost seccomp profile, `hostUsers: false` and `procMount: Unmasked` on the controller container |
| Default | Off | Off |

The default chart renders no Role, no RoleBinding and no service-account token, and it stays that way until you turn one of these on. The sandbox is never disabled in either mode. The in-process sandbox is preferred; Jobs run checks only when it cannot start.

### Job fallback

If the guided installer made the release, answer `job` when it asks how checks are isolated (run `forgecommand setup kubernetes --resume`, or `install.sh --kubernetes` again) instead of running the `helm upgrade` below. With `job`, only checks run in the cluster. Implementation work runs on an enrolled machine outside the cluster, and a setup that answered `job` from the start cannot run or qualify implementation work in the pod. For a release installed by hand:

```bash not-tested=needs-kubernetes
helm upgrade forgecommand ./deploy/helm/forgecommand --namespace "$NAMESPACE" --reuse-values --set verification.jobFallback.enabled=true
```

All of this lands in the release namespace. Below, `<release>` stands for the chart's full name, explained under [Check that it is running](#5-check-that-it-is-running):

- A ServiceAccount named `<release>-check-launcher`, which the controller pod runs as. A short-lived API token (one hour, refreshed automatically) is projected into the controller container only, not the init container and not the check pods.
- A namespaced Role and RoleBinding. They allow `create`, `get`, `list`, `watch` and `delete` on `jobs`, `get` and `list` on `pods` (the only way to find the pod a Job created), and `get` on `pods/log`. Nothing is cluster-wide, and there is no access to Secrets, ConfigMaps or anything else.
- A NetworkPolicy named `<release>-checks` that denies all traffic, including DNS, to and from the check pods.

A check runs in five steps:

1. The controller copies the candidate worktree (files, directories and symlinks, without Git metadata, at most 512 MiB) to a folder under `.runtime/check-inputs/` on its own state volume and computes a digest of the copy.
2. It creates one Job. The check pod uses the controller image and runs as user 10001 with a read-only root filesystem, no capabilities, the `RuntimeDefault` seccomp profile and no service-account token. It has an in-memory `/tmp`, the limits from `verification.jobFallback.resources`, and a deadline. It mounts only that one copy, read-only, through a subPath of the state claim, on the controller's node (the claim is `ReadWriteOnce`).
3. Before running anything, the pod recomputes the digest of what it sees and refuses to run on a mismatch. It also tries addresses that are reachable by default (the Kubernetes API address and the cluster DNS servers) and runs the check only when every one of them is cut off. A cluster that does not enforce NetworkPolicy therefore fails closed instead of running candidate code with a network.
4. The pass or fail is the exit status Kubernetes records for the container. The pod's log carries one record with the bounded output and digests. The controller checks the input digest, the command digest, the output digest, and that the record's exit code equals the recorded exit status. Anything that does not match, any missing permission and any unknown Job or pod state is a failed check, never a pass.
5. The controller deletes the Job and the copy, also when something went wrong. Jobs carry a time-to-live too, so a controller that stopped mid-check leaves nothing behind.

Limits to know:

- The copy has no Git metadata, so a required check that runs Git commands fails in a Job. Prefer checks that need only the files.
- Each check adds a few seconds for scheduling and for the isolation test.
- If `networkPolicy.egress.restrict` is true, add a rule in `networkPolicy.egress.rules` that lets the controller reach the Kubernetes API server, or the fallback reports `unavailable`.
- The chart refuses `verification.jobFallback.enabled=true` with `networkPolicy.enabled=false`, because the check pods have no network only through that policy.

The check image must be pinned by digest, because a tag can be moved to different files. Set `image.digest` (`sha256:` and 64 hex characters, the digest of the image you tested), or set `verification.jobFallback.image` to an image ending in `@sha256:` and the digest. With `verification.jobFallback.enabled=true` and neither, the chart refuses to render. The `helm upgrade` above therefore works only on a release that already sets `image.digest`; if yours does not, add `--set image.digest=sha256:<digest>`. [Read the digest to pin](offline-bundle.md#read-the-digest-to-pin-for-kubernetes) says how to get it and what to do when a check is refused with "ran a different image than the approved digest". The controller accepts a result only when the pod had exactly one container, named `check`, running the approved image. The `imageID` the cluster reports for that container must read `<repository>@sha256:<digest>` or `docker-pullable://<repository>@sha256:<digest>` with the approved digest. A bare `sha256:` value, an empty value, another algorithm or a different digest is refused and the check fails closed. If your runtime reports another form, use the pod profile instead. It also refuses a check pod that differs from the Job the controller created, for example one with an added label or a different command, and the refusal names the field. If your cluster injects sidecars or mutates pods, disable that for pods labeled `app.kubernetes.io/component: check`.

Keep the check image the same release as the controller. The controller refuses a result from an older image (it reports that the check Job image is older than this controller). After an upgrade, move `image.digest` to the new release's digest.

Confirm the path and the permissions. Doctor should report `sandbox.controller_checks` as HEALTHY with path `job-fallback`. The first `can-i` answers yes and the second no:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint doctor --json
kubectl -n "$NAMESPACE" get role,rolebinding,serviceaccount
kubectl -n "$NAMESPACE" auth can-i create jobs.batch --as "system:serviceaccount:${NAMESPACE}:forgecommand-check-launcher"
kubectl -n "$NAMESPACE" auth can-i get secrets --as "system:serviceaccount:${NAMESPACE}:forgecommand-check-launcher"
```

If doctor says `unavailable` and `the service account is not allowed to: ...`, the Role or RoleBinding was removed or changed, and `helm upgrade` with the same values restores them. If it says the Kubernetes API could not be reached, allow the API server in `networkPolicy.egress.rules`. If a check reports that the pod could still reach the network, the cluster's network plugin does not enforce NetworkPolicy. Use a plugin that does, or the pod profile.

### Pod profile

Use this where you control the nodes and they support user-namespace pods. Install the seccomp profile on every node that can run the controller pod, because the kubelet reads it from its seccomp folder. The guided installer cannot reach your nodes, so it shows the command to run on each one and asks whether the file is there. If the guided installer made the release, answer `pod-profile` when it asks how checks are isolated instead of running the commands below. For a release installed by hand, run this on each node, from the source folder:

```bash not-tested=needs-admin
sudo install -D -m 0644 deploy/security/seccomp/forgecommand-check-sandbox.json /var/lib/kubelet/seccomp/forgecommand/check-sandbox.json
```

Then switch the release over:

```bash not-tested=needs-kubernetes
helm upgrade forgecommand ./deploy/helm/forgecommand --namespace "$NAMESPACE" --reuse-values --set security.checkSandbox.profile=forgecommand/check-sandbox.json
```

On nodes that enforce AppArmor, also load `deploy/security/apparmor/forgecommand-check-sandbox` on each node with `sudo apparmor_parser -r -W`, and add `--set security.checkSandbox.appArmorProfile=forgecommand-check-sandbox` to the `helm upgrade`.

This changes only the controller container. It gets a `Localhost` seccomp profile (Docker's default allow-list plus `clone`, `unshare`, `mount`, `umount2` and `pivot_root`), `procMount: Unmasked`, and a pod user namespace (`hostUsers: false`) that `Unmasked` requires. It stays non-root with every capability dropped, a read-only root filesystem and no privilege escalation. The pod still has no API token, and the chart still renders no Role.

On a `kind` cluster the setup does the node steps itself, each after your yes, and shows every command first. It copies the profile file into each node and unmounts the files kind mounts over the node's DMI folder (`/sys/devices/virtual/dmi/id`), because a pod with its own user namespace cannot start while they are mounted. That unmount lasts until the node restarts, so after a restart run the setup again. Where a node mounts `/sys` read-only, the setup also remounts it read-write with `mount -o remount,rw,nosuid,nodev,noexec /sys`, because a pod with its own user namespace cannot start otherwise. On any other cluster, run `sudo mount -o remount,rw,nosuid,nodev,noexec /sys` yourself on a node that mounts `/sys` read-only.

If the profile file is missing on the node, the pod does not start (`CreateContainerError`). If the cluster does not support user-namespace pods, the API server or kubelet refuses the pod. Both show in `kubectl describe pod`. Remove the setting, or use the Job fallback, to go back.

### Run the setup without prompts

For a repeatable setup, give the wizard an answers file instead of answering at a terminal. [Run it without prompts](setup-wizard.md#run-it-without-prompts) says what goes in the file and which steps it cannot answer. The file never holds a key, and the wizard stops before the model connection is added unless the file names that connection's exact id to confirm it (below). Without that id, you finish with the wizard at a terminal, as in [Run the setup wizard](#6-run-the-setup-wizard). Write the file on your machine first, and keep it private (`chmod 600 answers.json`).

The pod's root filesystem is read-only, so `kubectl cp` into it can fail. Send the file on standard input instead. Run this on your machine; it needs `-i` and no terminal:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec -i forgecommand-0 -- sh -c 'umask 077; cat > /var/lib/forgecommand/answers.json' < answers.json
```

Run the wizard with the file. It does the steps it can answer from the file and stops at the first one that needs you, which depends on the cluster. It prints the step and the reason, and exits with status 1 whenever setup is not complete:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint setup wizard --answers /var/lib/forgecommand/answers.json --plain
```

No agent command-line tool in the pod yet? Put `"agent-program": {"skip_agent_program": true}` in the file ([Set up without the agent tool](setup-wizard.md#set-up-without-the-agent-tool)). The wizard then does every step that does not need the agent tool and ends with "Set up except the agent tool" and exit status 3. That is not Complete. Its one next step is to copy the agent program into the pod. Run `forgecommand setup kubernetes --resume` at a terminal (it asks which program to copy). Or give `agent_program_source` in the file's `cluster-host-action` step, leave `skip_agent_program` out, and run that command.

When it stops, it says at which step and why. A pod that cannot create user namespaces stops at the check sandbox step or at the agent program step. It prints the command to run on your machine (`forgecommand setup kubernetes --resume`). A setup that gets further stops at the model connection step, unless the file gives `confirm_connection` with the connection's exact id ([Run it without prompts](setup-wizard.md#run-it-without-prompts)). Add a model server without prompts as in [Add a model server](#add-a-model-server), or finish by hand with `--resume` at a terminal, as in [Run the setup wizard](#6-run-the-setup-wizard). Then remove the file:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- rm /var/lib/forgecommand/answers.json
```

### From your machine without a terminal

With no terminal (a script or a scheduled job), give the host command the same file and it runs the pod's wizard for you:

```bash not-tested=needs-kubernetes
forgecommand setup kubernetes --answers answers.json
```

It does its own steps first, then sends the rest of the file to the pod over `kubectl exec` and runs the pod's wizard with it, with no terminal. The file is kept private on both sides and removed afterward. The exit status says how it ended:

- 0: "Complete: The wizard in the pod reports that setup is complete."
- 3: "Set up except the agent tool: every step that does not need the agent tool is done. Setup is not complete." The next step is the one above.
- any other number N: "Not complete: The setup in the pod stopped (exit code N); what it reported is shown above and nothing it finished is undone. Fix what it names, then continue with the command below." The command is shown.

A file that installs from your own registry and runs without prompts needs these answers. The host steps are confirmed with the first three `confirmations`, and the namespace is chosen under `cluster-context`. `cluster-choices` and `cluster-image` shape the install. The last two entries go to the pod's wizard (the file's `configure` step creates the agent tool's empty configuration folder, and `agent-program` leaves the agent tool out):

```json
{
  "schema_version": "1.0",
  "confirmations": {"cluster-context": true, "cluster-namespace": true, "cluster-release": true},
  "inputs": {
    "cluster-context": {"namespace": "forgecommand"},
    "cluster-choices": {"model_placement": "none", "check_sandbox": "job"},
    "cluster-image": {"image": "registry.example.test/forgecommand@sha256:<64 hex digits>"},
    "configure": {"create_agent_config_folder": true},
    "agent-program": {"skip_agent_program": true}
  }
}
```

Give the image as the digest-pinned reference you pushed (see [Read the digest to pin](offline-bundle.md#read-the-digest-to-pin-for-kubernetes)). Such a run does every step it can. It then stops at the repository step with exit status 1 ("any other number N" above), because a repository is brought in from your machine. Finish with `forgecommand setup kubernetes --resume` at a terminal.

An answers file confirms adding a model connection, and assigning a job to it, only by naming the exact connection id: `"confirm_connection": "model-server-1"` under `model-connection` and `"confirm_assignment": "model-server-1"` under `model-jobs` (see [Run it without prompts](setup-wizard.md#run-it-without-prompts)). Any other value is refused and nothing is changed; the history shows the reason "confirmed by answers file". Without the key, the pod's wizard stops at that step (any other number above) and names the key and the id to give. Add it to the file and run the command again, or run the step once at a terminal in the pod.

With no answers file and no terminal, the command stops plainly at step 1 (it needs you to confirm the cluster) and names that step; nothing is changed. When `~/.local/bin` is not on your `PATH`, the resume command is shown with its full path, for example `/home/example/.local/bin/forgecommand setup kubernetes --resume`.

### Accounts, set-password links and device tokens

Accounts and device tokens are made in the pod with the same commands as on a machine; [Administer from the command line](administer-from-the-cli.md#create-accounts-for-people) explains each. Running a command with `kubectl exec` acts as the local operator, so limit who may `exec` in the namespace. Create an account and list the accounts:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint account create Alex --role admin --yes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint account list
```

A person chooses their own password with a one-time setup code. It is shown once, works once and is valid for 24 hours; hand it over privately. `--no-qr` leaves out the QR code, and `--origin` names the address the sign-in link should use (see [Let a person choose their password](administer-from-the-cli.md#let-a-person-choose-their-password)):

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint account setup-code Alex --no-qr --yes
```

Issue a device its own access token, which is printed once, and list the tokens without their secrets. Then attach the device to the account; `<token-id>` is the Token ID the issue command printed (see [Issue access to a device](administer-from-the-cli.md#issue-access-to-a-device)):

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint token issue --principal reader-phone --kind human --preset dashboard-read --expires-in 30d --no-qr
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint token list
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint account attach reader-phone --account Alex --yes
```

Revoke a token when a device is lost. This cannot be undone:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint token revoke "<token-id>" --reason "phone lost"
```

### Look at the settings

Show the controller's stored settings, their version and which repositories may use a cloud connection, then the latest changes with who made them and why:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint settings show
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint settings history
```

### Cloud access and keys

Cloud access is off at install, and turning it on is described in [Turn cloud access on and off](cloud-access.md). The commands for keys are the ones in [Store a key](cloud-access.md#store-a-key) and [Rotate, test and remove a key](cloud-access.md#rotate-test-and-remove-a-key), run through `kubectl exec`. A key's value is never typed on a command line and never shown again.

Store a key. It is read from a file on your machine through standard input, so it never appears in a command, in your shell history or in the pod's process list. Keep the file private, and delete it afterward. `--host` is the one host the key may be sent to. This is for the operator, who holds a real key:

```bash not-tested=needs-model-endpoint
kubectl -n "$NAMESPACE" exec -i forgecommand-0 -- forgecommand-entrypoint secrets add hosted-one --source encrypted --host api.example.test --yes < key.txt
```

List the stored keys, which shows names, hosts and status, never a value:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint secrets list
```

Rotating a key puts in a new value and switches it in. When connections use the key, it first proves the new value with one small call for each of them and changes nothing if a call fails; with no connection it says so and does not check the value. The new value comes from a file in the same way:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec -i forgecommand-0 -- forgecommand-entrypoint secrets rotate hosted-one --yes < new-key.txt
```

Test a key. This reads it now and asks each connection's provider for its model list; no prompt is sent. It needs a real hosted API:

```bash not-tested=needs-model-endpoint
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint secrets test hosted-one
```

A key cannot be removed while a connection uses it. Remove the connection first, then the key, which wipes its value. These two commands act on a connection and a key you added earlier (here, a key and a connection called `hosted-one`, made with [Add a model server](#add-a-model-server)). On a cluster where they do not exist the commands are refused with `There is no model connection` or `There is no stored key`, and nothing is changed. Use the names of yours:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint models remove hosted-one --yes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint secrets remove hosted-one --yes
```

### Sign in through an identity provider

[Sign in through an identity provider](identity-provider.md) describes what to set up at the provider, how groups become roles, what `doctor` reports and what to do about each problem. This section covers only what differs on Kubernetes: where the files go, and how the commands run.

The provider must be reachable over HTTPS from inside the pod, by the address you give as `--issuer`, and its private certificate authority file (if it has one) is copied in as below. A person can sign in through the provider only once a first administrator account exists (see [Accounts, set-password links and device tokens](#accounts-set-password-links-and-device-tokens)).

Sign-in is served by the authenticated listener, which the minimal install leaves off. Turn it on first. The listener needs no Kubernetes Secret, because the controller issues its own tokens and keeps their hashes in its database. The controller starts the listener once some way to sign in exists (a token, an account with a password or setup code, or a sign-in provider), with no pod restart. So issue a token first (the command has no `--yes`; the token is printed once, so keep it where only you can read it). Then upgrade the release with the listener on, keeping the other values:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint token issue --principal "<account-name>" --kind human --scope read --expires-in 12h
```

```bash not-tested=needs-kubernetes
helm upgrade forgecommand ./deploy/helm/forgecommand --namespace "$NAMESPACE" --reuse-values --set listener.enabled=true --wait --timeout 10m
```

Reach the listener from your machine with a port-forward, which stays in the foreground until you press Ctrl+C. Use the same port number on both sides: the listener only handles requests addressed to its own port, and refuses any other with a message naming the address. The return address to register at the provider is the address you open in the browser followed by `/sign-in`, for example `http://127.0.0.1:8766/sign-in` with this port-forward:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" port-forward service/forgecommand-api 8766:8766
```

If people reach the listener through an Ingress or proxy that ends TLS in front of it, the listener takes plain HTTP from it (the chart value `listener.allowPlainHttp=true`). It must also know the public host name the Ingress serves, for example `forgecommand.example.com`. Without that name it refuses every request the Ingress forwards, with a message that the address is not one it serves.

Turn plain HTTP on together with the listener, then run the guided setup again. It sees that the release takes plain HTTP and has no host name. It asks for the name (the step "Name the listener's public host"; in an answers file, `listener_host_names` under `cluster-listener-host`). It shows the change and, after your yes, sets it as `listener.allowHosts` on the release. Give the name alone, as the browser shows it, with no `https://` and no path. The controller pod restarts once; it is paused and drained first.

```bash not-tested=needs-kubernetes
helm upgrade forgecommand ./deploy/helm/forgecommand --namespace "$NAMESPACE" --reuse-values --set listener.enabled=true --set listener.allowPlainHttp=true --wait --timeout 10m
```

```bash not-tested=needs-kubernetes
forgecommand setup kubernetes --resume
```

An install made before this release that already takes plain HTTP behind an Ingress needs the name once in the same way: run `forgecommand setup kubernetes --resume` and give the host name when it asks.

Behind an Ingress, every request reaches the controller from the Ingress controller's pod address, so people share one sign-in wait and the audit trail shows the Ingress. Name the Ingress network once with `forgecommand setup setting trusted_proxies --add 192.0.2.0/24`, then restart the controller. Give the addresses of the Ingress controller's pods, or the narrowest network that holds them, and not the whole pod network, because anything inside the range can set the client address the controller records. The controller then uses the client address the Ingress appends to `X-Forwarded-For`. With the chart, the same list is the value `listener.trustedProxies`, for example `--set-json 'listener.trustedProxies=["192.0.2.0/24"]'`. It passes one `--api-trusted-proxy` per entry and joins the saved list. The chart value `listener.allowOrigins` takes dashboard addresses off the controller's start line the same way: change it and run `helm upgrade`. Addresses saved in the settings stay allowed until you remove them with `setup setting api_allow_origins --remove`.

Tell the controller which dashboard address the browser shows. The controller prints the return address only for an address it has been told to allow. Give it as `scheme://host[:port]` with no path: `http://127.0.0.1:8766` for that port-forward, or the address of your proxy or ingress. A proxy or Ingress is set up by hand, outside ForgeCommand, and the chart does not create one; no particular product is claimed as qualified. The command shows the change and prints the command that confirms it; run that one with the digest it prints:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint setup setting api_allow_origins --add "<dashboard-address>"
```

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint setup setting api_allow_origins --add "<dashboard-address>" --confirm "<plan-digest>"
```

Find the secret directory. It is a directory on the controller's state volume, and the command prints it. While sign-in is off it does not print the return address yet; `configure` and `test` print it once sign-in is set up:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint sign-in oidc show
```

The pod's root filesystem is read-only, so the files go into that directory on the state volume, and they must belong to the controller's user (not to you) and have the right mode. Send each file through standard input (`exec -i`) to the controller's own command. That command runs as the controller's user, makes the directory (mode 700) if it is missing, sets the file's mode as it writes and checks the result. So the secret never appears in a command or in the pod's process list. Do not mount the secret as a Kubernetes Secret volume instead: a mounted Secret is a symbolic link, and the controller refuses a link. Run these where the two files are, named `client-secret.txt` (the secret the provider gave you) and `provider-ca.pem` (the authority's certificate, a PEM file, only for a provider with a private certificate authority):

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec -i forgecommand-0 -- forgecommand-entrypoint sign-in oidc secret set < client-secret.txt
```

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec -i forgecommand-0 -- forgecommand-entrypoint sign-in oidc ca set < provider-ca.pem
```

Each command prints the path it used. Use those paths, which sit in the directory that `sign-in oidc show` printed, as `<secret-directory>/client-secret` and `<secret-directory>/provider-ca.pem` below.

To rotate the secret, run the client secret command again with the new file. Keep your copy of the secret private, and delete it afterward.

Configure, test and turn off sign-in through the controller's command, with the same `kubectl exec`. The options and what they do are in [Configure and test](identity-provider.md#configure-and-test); `configure` and `disable` show the change and ask `y/N`, so they use `-it` and run at a terminal. The provider's address, client id, group names and label are yours:

```bash not-tested=needs-identity-provider
kubectl -n "$NAMESPACE" exec -it forgecommand-0 -- forgecommand-entrypoint sign-in oidc configure --issuer "<provider-address>" --client-id "<client-id>" --secret "file:<secret-directory>/client-secret" --ca-file "<secret-directory>/provider-ca.pem" --admin-group "<admin-group>" --operator-group "<operator-group>" --label "<button-label>"
```

```bash not-tested=needs-identity-provider
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint sign-in oidc test
```

Check it, then try the sign-in page as in [Configure and test](identity-provider.md#configure-and-test). The check does not contact the provider:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint doctor
```

To turn it off, which also removes the provider's settings (it asks `y/N`, so it uses `-it` as `configure` does):

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec -it forgecommand-0 -- forgecommand-entrypoint sign-in oidc disable
```

### Add a model server

A model server can be added through the setup wizard, which also qualifies it, or without prompts with the commands below. In the pod, `127.0.0.1` is the pod itself, so give the address of the machine that runs the server as the cluster's pods reach it, as an IP address (for example `http://192.0.2.20:8000/v1` on a private network). The wizard is described in [Run the setup wizard](#6-run-the-setup-wizard); when its Advanced step asks whether to declare more model servers, answer yes ([More model servers](setup-wizard.md#more-model-servers-advanced-optional) lists what it asks).

Without prompts, declare the server in two steps. The first prints what would change and a digest, and changes nothing (it exits with status 4 on purpose). `--plain-http-statement` is your written statement that prompts and code cross your network unencrypted; it is needed for a server that is not on this machine and not behind https. Use the server's literal IP address both in the address and after `--private-target`:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint setup endpoint add model-server-1 --url "http://<server-ip>:8000/v1" --private-target "<server-ip>" --plain-http-statement "I accept unencrypted traffic to this server on my own network" --context-capacity 65536 --max-output-tokens 8192 --developer-role yes --plan
```

At a terminal the command asks for any of the three limits you leave out; a script (no terminal) must give all three, otherwise it stops with `SETUP_ENDPOINT_LIMITS_MISSING`, naming each missing option, and changes nothing. Then run the same command with `--confirm` and the digest the plan printed. The server's own model list is read first; nothing is sent to the server after that, and the server still has to be qualified before it gets work:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint setup endpoint add model-server-1 --url "http://<server-ip>:8000/v1" --private-target "<server-ip>" --plain-http-statement "I accept unencrypted traffic to this server on my own network" --context-capacity 65536 --max-output-tokens 8192 --developer-role yes --confirm "<digest>"
```

Connect a hosted API to a key you stored (see [Cloud access and keys](#cloud-access-and-keys)). The address must be https, up to and including the version, and the key must be bound to that address's host:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint models add hosted-one --kind hosted-api --api openai-chat --base-url "https://api.example.test/v1" --key hosted-one --model "<model-name>" --yes
```

Then list the model connections, what each is and which jobs use them:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint models list
```

A hosted API connection needs a stored key; see [Cloud access and keys](#cloud-access-and-keys). To take a connection away again, see the end of that section.

### Read attachments and pictures

[The capability registry](../capabilities-deployment.md) describes what a deployment can do with PDF files, `.docx` files and pictures. In this install:

- PDF: the text cannot be read. The image has no `pdftotext` program, and no chart value adds it. A PDF is still attached, and is listed by name.
- `.docx`: the file is read in a sandbox inside the controller pod, so the pod needs the pod profile, the `security.checkSandbox.profile` chart value, described in [Pod profile](#pod-profile). Running checks as Jobs does not help, because attachments are not read in a Job. To check it, attach a small `.docx` to a message in a project; the sent message shows "Text read locally". The `parsers` part of `GET /api/v1/capabilities/deployment` says only that the programs are installed, even when the sandbox cannot start.
- Pictures, local model: the model server's entry needs picture input on (`accepts_images`) and the role `vision`. `forgecommand setup endpoint pictures` turns it on, as in [the host guide's picture steps](install.md#read-attachments-and-pictures). The model must really read pictures; ForgeCommand does not check this.
- Pictures, cloud: an administrator [turns cloud connections on](cloud-access.md#turn-cloud-connections-on-or-off), and the person chooses "Allow cloud access for this request". This needs an agent command-line tool of a kind that takes picture files on the job list; a hosted API connection does not read pictures.

### Repositories after setup

A repository is a Git checkout ForgeCommand may work in. [Look at your repositories](administer-from-the-cli.md#look-at-your-repositories), [Add a checkout after setup](administer-from-the-cli.md#add-a-checkout-after-setup) and [Pause and resume a repository](administer-from-the-cli.md#pause-and-resume-a-repository) describe the commands and what each answers. This section covers only what differs in a cluster: where the checkout goes, and how the controller is stopped while the registry is written. The release is named `forgecommand`, its pod `forgecommand-0`, its state volume claim `state-forgecommand-0` and its projects volume claim `forgecommand-projects`; change the names if yours differ (`kubectl -n "$NAMESPACE" get pvc` lists the claims).

List the repositories, then look at one. A new release has none until setup registers the first, as in [Run the setup wizard](#6-run-the-setup-wizard):

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint repo list
```

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint repo show "<project-id>"
```

To add one, first put the checkout where the controller can reach it. The pod keeps its checkouts in the projects volume, at `/var/lib/forgecommand-projects`, and the image has Git, so clone the repository there as the controller's user. `<repository-address>` is the address you clone from, and `<checkout-name>` is a new folder name of your choice. The pod needs a route to that address and, for a private repository, the credentials Git asks for; a private repository over SSH needs a key in the pod, which this guide does not set up:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- git clone "<repository-address>" "/var/lib/forgecommand-projects/<checkout-name>"
```

Plan the entry. This writes nothing and ends with status 4, which here means "waiting for your confirmation". Read the plan, then keep its digest. If it asks for `--provider` or says the default branch is not recorded, follow [Add a checkout after setup](administer-from-the-cli.md#add-a-checkout-after-setup) and plan again:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint repo add "/var/lib/forgecommand-projects/<checkout-name>" --visibility private --plan
```

Write the entry with the plan's digest and the same options. Run it in the running pod, as above: the controller serves a control socket there, so it registers the repository live and the pod is not stopped or restarted. A new, short-lived pod cannot see that socket and would refuse while the controller runs:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint repo add "/var/lib/forgecommand-projects/<checkout-name>" --visibility private --confirm "<plan-digest>"
```

List the repositories again, as above, to see the new one. Pausing a repository stops new work from starting in it until you resume it; nothing is deleted:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint repo pause "<project-id>"
```

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint repo resume "<project-id>"
```

The projects volume is not in a backup, because a checkout's remote is its backup. Importing a repository from a Git bundle reads the bundle on standard input, which this guide's command form does not show, so it is not described here. Cloud access per repository is on [Turn cloud access on and off](cloud-access.md#let-a-repository-use-the-cloud).

### Security assessments

A security-assessment connection lets the controller ask a separate assessment service to scan a target. [Connect a security-assessment service](security-assessments.md) describes what you need at the service, what the profile holds and what each command answers. This section covers the connection commands in a cluster: the key and the profile go in through standard input, and every command runs through `kubectl exec`. A connection is a record: registering, checking and probing it scan nothing, and a connection starts as `registered`, which no plan step can name.

The controller sends the key over an encrypted (https) address, or to a service on its own machine. It refuses to send a key over plain http to another machine, so the service's address must be an https address that the pod can reach.

Store the key as in [Cloud access and keys](#cloud-access-and-keys): the value is read from a file on your machine through standard input (`-i`), never typed on a command line. `--host` is the host of the service's address, the one host the key may be sent to. Keep the file private, and delete it afterward:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec -i forgecommand-0 -- forgecommand-entrypoint secrets add assess-key --source encrypted --host "<service-host>" --yes < key.txt
```

The command that registers a connection reads a profile from a file, and the pod's root filesystem is read-only. Save the profile from [Write the profile](security-assessments.md#write-the-profile) as `quick-scan.json` on your machine, then send it on standard input into the state volume, as for [the setup answers](#run-the-setup-without-prompts):

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec -i forgecommand-0 -- sh -c 'umask 077; cat > /var/lib/forgecommand/quick-scan.json' < quick-scan.json
```

Register the connection with the same plan and confirm pair as on the host. The plan changes nothing and prints a digest; run the second command with that digest. Use the same options in both. Repeat `--target` for each target; the address ends in `/api`:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint assessments add --id assess-one --name "Example assessment" --url "<service-address>" --key assess-key --target 11111111-1111-4111-8111-111111111111 --target 22222222-2222-4222-8222-222222222222 --profile quick-scan=/var/lib/forgecommand/quick-scan.json --plan
```

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint assessments add --id assess-one --name "Example assessment" --url "<service-address>" --key assess-key --target 11111111-1111-4111-8111-111111111111 --target 22222222-2222-4222-8222-222222222222 --profile quick-scan=/var/lib/forgecommand/quick-scan.json --confirm "<plan-digest>"
```

List the connections, then look at one. The listing shows profiles by name only, and never a key:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint assessments list
```

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint assessments inspect assess-one
```

Change a connection with a plan and a confirm. Giving `--target` or `--profile` replaces the whole list, so repeat the option for every item you want to keep. Turning a connection on is a recorded decision, and after it a plan step may name the connection:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint assessments edit assess-one --name "Renamed assessment" --plan
```

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint assessments edit assess-one --name "Renamed assessment" --confirm "<plan-digest>"
```

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint assessments enable assess-one --plan
```

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint assessments enable assess-one --confirm "<plan-digest>"
```

Probe the connection. A probe asks the service which targets and scanners it has and which of your registered targets are missing. It is read-only: at most three requests and no run. Show the plan, then run it with its digest. A missing target is not an error of the probe; the exit status is 0 when the service answered as expected and 1 when it did not:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint assessments probe assess-one --plan
```

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint assessments probe assess-one --confirm "<plan-digest>"
```

Turn a connection off, which stops a new plan step from naming it, and remove it. Removal is refused while unfinished work still refers to the connection. The stored key stays until you remove it:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint assessments disable assess-one --plan
```

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint assessments disable assess-one --confirm "<plan-digest>"
```

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint assessments remove assess-one --plan
```

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint assessments remove assess-one --confirm "<plan-digest>"
```

Each `--confirm` command above runs with the controller running. If a command is refused because it holds the controller's lock, stop the controller and run it in a one-off pod, as in [Repositories after setup](#repositories-after-setup). A refusal for a key bound to another host, or a plan digest that no longer matches, reads as in [If something is refused](security-assessments.md#if-something-is-refused).

Once a plan you confirmed carries an assessment step, the commands that read and change its runs (`assessments runs`, `retry`, `waive`, `stop` and `task cancel`) are the ones in [See where a step stands](security-assessments.md#see-where-a-step-stands). Run them with the same `kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint` prefix as above.

### Skills

A starter skill is a folder of written instructions that ForgeCommand ships and that an agent is given along with a task; all three are off until an administrator turns one on. [Turn the starter skills on and off](skills.md) says what each one is and what turning one on means. This section covers only the commands in a cluster: each runs through `kubectl exec`, as a program that talks to the controller's own files, so it needs no sign-in. Every change shows a plan and a digest first, and waits for you to run the same command again with that digest.

Ask for the plan of a starter for every project. `--json` is an option of the whole program, so it comes before `skill`. It prints the plan as data, with the whole digest in `precondition_digest`. The plan writes nothing and ends with status 4, which here means "waiting for your confirmation":

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint --json skill add-starter careful-change --target deployment --plan
```

Read the plan, then run the same command with `--confirm` and the digest:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint skill add-starter careful-change --target deployment --confirm "<plan-digest>"
```

To give a starter to one project only, name a registered repository. List the ids first, as in [Repositories after setup](#repositories-after-setup), then plan and confirm the same way:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint repo list
```

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint --json skill add-starter write-tests --target "project:<project-id>" --plan
```

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint skill add-starter write-tests --target "project:<project-id>" --confirm "<plan-digest>"
```

Check that a starter is on. It is now an ordinary skill in the list; the second command shows its assignment and the first lines of its instructions:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint skill list
```

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint skill inspect careful-change
```

While a starter is on, list its fixtures. Running one asks an agent, through a model you have set up, to do the fixture's task, so it needs a real model endpoint and is left to you; see [Run a starter's fixture](skills.md#run-a-starters-fixture) for what a pass shows. Use the id of a model from `models list`:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint skill fixtures careful-change
```

```bash not-tested=needs-model-endpoint
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint skill fixture-run careful-change --endpoint "<endpoint-id>" --reason "<reason>"
```

Turn a starter off. This records that it is not to be used and deletes nothing:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint --json skill disable careful-change --plan
```

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint skill disable careful-change --confirm "<plan-digest>"
```

Remove a starter so that it is offered again. A skill that is still given to someone cannot be removed, so take it back first with the target you gave when you turned it on, then remove it. The remove plan has its own digest:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint --json skill unassign careful-change --to deployment --plan
```

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint skill unassign careful-change --to deployment --confirm "<plan-digest>"
```

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint --json skill remove careful-change --plan
```

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint skill remove careful-change --confirm "<new-digest>"
```

A skill goes to work on this machine, or to a managed machine that reports skills; [Skills on another machine](skills.md#skills-on-another-machine) says what happens to the rest. If a command is refused because it holds the controller's lock, stop the controller and run it in a one-off pod, as in [Repositories after setup](#repositories-after-setup).

### Emergency stop

An emergency stop makes the controller take no work and keeps the evidence. It is audited. Set it when something is going wrong and you want the controller to stop dispatching at once:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint emergency-stop
```

Check that it took effect, then clear it to resume. A reason is required and goes in the history. A restored controller starts emergency-stopped too, as in [Restore](#restore):

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint --json status
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint clear-emergency-stop --reason "Checked, safe to resume"
```

### Emergency sign-in link

If nobody can sign in any other way, someone who can run a command in the controller's pod can issue a one-time emergency sign-in link. The command does not need the emergency passphrase and does not change it. It has no terminal, so `--yes` is required. Set `NAMESPACE` as in the rest of this guide.

The signed-in listener starts only after the first access token exists. If you have not issued one yet, issue one first (see [Sign in through an identity provider](#sign-in-through-an-identity-provider)):

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint token issue --principal "<account-name>" --kind human --scope read --expires-in 30d
```

Issue the link. `--origin` is the address your browser will use; for a port-forward it is the machine's own loopback address with the listener's port (8766 below, as in [Sign in through an identity provider](#sign-in-through-an-identity-provider)):

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint admin emergency link --yes --origin http://127.0.0.1:8766
```

See [What only the command line does](administer-from-the-cli.md#what-only-the-command-line-does).

In another terminal, reach the listener with a port-forward. It stays in the foreground until you press Ctrl+C. Use the same port on both sides, bound to the loopback address:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" port-forward --address 127.0.0.1 service/forgecommand-api 8766:8766
```

Open the printed link in a browser. It works once and for 10 minutes. Afterward, acknowledge the use so the red notice on Status goes away:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint admin emergency acknowledge --yes
```

[Sign in](sign-in.md#emergency-sign-in) has the details.

### Load your own documents

The Docs page shows Markdown documents from the documents folder, `/var/lib/forgecommand/.runtime/state/docs/` in the pod, which is on the state volume. The usual way to add one is the Upload button on the Docs page, which you reach as in [Open the dashboard](#8-open-the-dashboard); [Load your own documents](read-status.md#load-your-own-documents) describes the page.

The folder may not exist on a new install. To copy a file in instead, make the folder and send the file on standard input, as for [the answers file](#run-the-setup-without-prompts), so both are owned by the user the controller runs as. Then load it with a sync, which says how many documents were loaded and names any file with a problem:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" exec -i forgecommand-0 -- sh -c 'mkdir -p /var/lib/forgecommand/.runtime/state/docs && cat > /var/lib/forgecommand/.runtime/state/docs/runbook.md' < runbook.md
kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand-entrypoint docs sync
```

Backups include the documents folder. The chart can also read a second, read-only folder from a volume claim that you provide and that already holds the Markdown files. It is off at install. Turn it on with `helm upgrade --reuse-values` and only the new `--set` options, which keeps every other setting of the release, including the ones a setup-wizard install chose. Use a claim, not a ConfigMap, because the reader refuses links. The folder is mounted at `/var/lib/forgecommand-docs-extra` unless you set `docs.extraSource.mountPath`. This one is named `example-docs`; use the name of yours:

```bash not-tested=needs-kubernetes
helm upgrade forgecommand ./deploy/helm/forgecommand --namespace "$NAMESPACE" --reuse-values --set "docs.extraSource.enabled=true" --set "docs.extraSource.existingClaim=example-docs" --wait --timeout 10m
```

The setup wizard keeps an option set this way when it next upgrades or reconfigures the release. It refuses, and prints the command that puts the release back, if you changed by hand a value it chose itself.

Run `docs sync` again, as above, to load them. The count the command prints is for the Docs folder; the mounted documents appear on the Docs page. Their author reads `mounted`, and nobody can change or remove them from the Docs page.

## If something goes wrong

Helm says the pod is not ready. Read the pod's log and its events:

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" logs forgecommand-0
kubectl -n "$NAMESPACE" describe pod forgecommand-0
```

Then look for the cause:

- A message that the state volume is missing or not writable, or that the claim is not bound: the cluster has no storage that can serve the claim. [Check the claim](#check-the-claim) below shows how to see why.
- The wizard stops. Nothing is undone. Run it again with `--resume`, as the wizard says.
- Helm says the pod is not ready, for example after a wrong image digest. Run `forgecommand setup kubernetes --resume`. The wizard repairs the release with `helm upgrade`, using the same chart and settings. A StatefulSet does not replace a pod that never became ready, so the wizard may offer to delete exactly one pod, `forgecommand-0`. It shows the `kubectl delete pod` command first and runs it only after a separate yes. The stored data is kept.
- A line starting `forgecommand: unsupported storage:` from the `migrate` step: see [If the state volume is on unsupported storage](#if-the-state-volume-is-on-unsupported-storage).
- An agent that will not start, or steps stopped because the pod is not the one the controller made: see [If the agent cannot start in the pod](#if-the-agent-cannot-start-in-the-pod) and [If the cluster adds security settings to step pods](#if-the-cluster-adds-security-settings-to-step-pods).
- A "Confirmation is required" message from the `migrate` step during an upgrade: the plan digest is missing or does not match. Plan again and pass the new digest.
- A "migration failed" or "migration stopped partway" message from the `migrate` step: the message names the schema the database stopped at and the copy made before the change. [If an upgrade stops partway](install.md#if-an-upgrade-stops-partway) explains the file and the steps to go back or to continue.

### Check the claim

If the state claim is not bound, the claim's events say why. List the claims and describe the state claim (for a release named `forgecommand` it is `state-forgecommand-0`):

```bash not-tested=needs-kubernetes
kubectl -n "$NAMESPACE" get pvc
kubectl -n "$NAMESPACE" describe pvc state-forgecommand-0
```

A claim stays `Pending` when the storage class it asks for does not exist or has no provisioner, or when no volume matches it. Create the storage class or a PersistentVolume, or set `persistence.storageClassName` to a class the cluster has, then continue with `forgecommand setup kubernetes --resume` or run `helm upgrade` again. Nothing is uninstalled and no data volume is deleted.

### If the state volume is on unsupported storage

The first container of the pod, the `migrate` init container, stops with exit code 78 and one log line that starts `forgecommand: unsupported storage:`. The line names the filesystem, for example `is on NFS, a network filesystem` or `is on an unrecognized filesystem`, or the missing capability, and says that the controller state volume must use local or block storage. The controller accepts a state volume only on ext4, XFS or Btrfs. Nothing on the volume is changed, and the same line is written on every retry, so `kubectl -n "$NAMESPACE" logs forgecommand-0 -c migrate` shows it however often the pod restarts. To fix it, reinstall with `--set persistence.storageClassName=<a local or block-backed class>` on a new volume.

### If the state volume is filling up

Backups accumulate on the state volume under `.runtime/backups`. `kubectl -n "$NAMESPACE" exec forgecommand-0 -- du -sh /var/lib/forgecommand/.runtime/backups` shows how much space they take. Copy the ones you want to keep off the cluster first, as in [Copy a backup off the cluster](#copy-a-backup-off-the-cluster). Then use ForgeCommand's own cleanup, which verifies old backups before it removes them: `forgecommand gc plan`, then `forgecommand gc apply --confirm` with the plan's digest. Its `backups` class ships disabled, and nothing runs the cleanup on a schedule; [Clean up old files](administer-from-the-cli.md#clean-up-old-files) says how to enable it.

### If a NetworkPolicy blocks traffic

Look at the policy with `kubectl -n "$NAMESPACE" get networkpolicy` and `kubectl -n "$NAMESPACE" describe networkpolicy`. With the default values the policy allows inbound traffic only to the dashboard listener, when it is on and `networkPolicy.ingress.from` names who may reach it, and to the worker port, when the worker listener is on. It allows all outbound traffic. If you restricted egress, check the rules in the description. The backup and restore Job pods are denied all ingress and egress. A custom `backup.command` that must reach a target outside the cluster needs a rule, for example `--set 'networkPolicy.jobs.egress.rules[0].to[0].ipBlock.cidr=192.0.2.0/24'` on a `helm upgrade --reuse-values`.

### If the agent cannot start in the pod

The agent program runs inside a sandbox that needs Linux user namespaces, and some clusters do not let a pod create them. In such a pod, checks still run, as separate Jobs, but the agent program cannot start, so implementation work and agent qualification cannot run in the pod. ForgeCommand marks the pod's own worker not dispatchable and gives the reason, which begins "This pod cannot start the agent program". The line "Not used for work: ..." shows beside the pod's worker in the model-server list on the Status page, under the model endpoint on the Fleet page, and beside each affected model endpoint under Admin > Models. Work goes to an enrolled machine outside the cluster, and with none enrolled it stops at the agent step. `forgecommand doctor --prerequisites` reports the same reason. Nothing inside the pod changes this, and installing another copy of the agent program does not help. Whether a cluster allows user namespaces in pods depends on the cluster's own settings, so ask whoever runs it.

### If the cluster adds security settings to step pods

Before a step's pod gets its credential, the controller compares the pod the cluster runs with the pod it asked for, including the image digest and every security setting. A step pod must run with exactly what the controller asked for, because the controller cannot tell a setting the cluster added from one someone tampered with. A cluster whose admission control adds a security setting to the step's container, such as a mutating webhook that sets an SELinux type, or changes a setting the controller set, has every step refused. The stopped step's detail reads like "the pod's security setting seLinuxOptions was not asked for by the controller", or "is not what the controller asked for" when the setting differs, and the pod is told "This pod is not the pod the controller made for this step, so the step was stopped." The cluster's test job is a step pod, so `forgecommand cluster check` fails the same way. Exempt the step namespace from that admission rule or webhook, then run the check again or retry the step.
