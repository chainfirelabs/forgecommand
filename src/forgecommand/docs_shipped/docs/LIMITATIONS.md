# Known limitations

This page lists what ForgeCommand does not do today, who is likely to notice, and what to do instead when there is a way. Each entry links to the guide that covers the area. A limitation listed here is not a promise to change it.

## Install and upgrade

### Network storage for the controller state

Who notices: anyone running the controller in a container or in Kubernetes with the state volume on NFS, SMB or CIFS.

The controller needs reliable file locking and atomic file publication on its state volume, and it does not accept network file systems for it. At start it stops with a message that begins `forgecommand: unsupported storage:` and names the file system. Put the state volume on local storage with ext4, XFS or Btrfs. See [Install in a container](guides/install-container.md) and [Install on Kubernetes](guides/install-kubernetes.md).

### Reset after a custom install location

Who notices: anyone who installed with their own state folder, launcher or service unit path and later runs `forgecommand setup reset`.

Reset covers only the default locations. When the setup used other paths, reset refuses and names them, and it removes nothing. Remove the files at those paths yourself. See [Install ForgeCommand](guides/install.md#remove-forgecommand).

### The backup timer and the stable launcher

Who notices: anyone with a source checkout beside an installed release on the same machine.

The backup timer uses the stable `forgecommand` launcher whenever it exists. It does not check that the launcher runs this install, so a source checkout beside a workstation install would back up with the workstation's release. See [Schedule backups](guides/administer-from-the-cli.md#schedule-backups).

## Model servers

### Adding a server qualifies the whole Fleet again

Who notices: anyone adding a second or third model server after setup.

Adding a server creates a new Fleet version, and every server in it is qualified again, including the ones you already had. Work does not continue on a server while it is being qualified, so drain the workers first and resume them afterward. The active Fleet keeps serving until you activate the new one. See [Change model servers](guides/model-server-changes.md#add-a-model-server-after-setup).

### Extra servers use plain HTTP only

Who notices: anyone adding a second server that needs `https://`.

An extra model server is accepted only at an `http://` address on this machine or on a private network. The wizard refuses an `https://` address before it changes anything. Use the server's plain address on your own network. See [Change model servers](guides/model-server-changes.md#add-a-model-server-after-setup).

### A server on another machine needs a worker there

Who notices: anyone qualifying a model server that runs on a second machine.

Qualification reads the server's restarts, out-of-memory kills and swap use from the machine it runs on, and that needs a ForgeCommand worker enrolled on that machine. Without one, the server cannot be qualified. The test requests themselves go straight to the server. See [Set up with the wizard](guides/setup-wizard.md) and [Install ForgeCommand](guides/install.md#a-model-server-on-another-machine).

### Hosted API connections

Who notices: anyone connecting a hosted model provider, or a proxy that uses a provider's request format.

The address must use `https` and a host name, with no user name, query or fragment. A hosted API connection always counts as cloud, so it is used only where [cloud access](guides/cloud-access.md) allows it. It serves four jobs: planner, reviewer, approval advice and answerer. It cannot serve other jobs. For those, use a local model server or an agent tool.

### Adapters are used for reviews only

Who notices: anyone who registers an adapter expecting it to plan work or run steps.

A turned-on adapter is chosen only for reviews. A profile can name the planner role, but nothing routes planning to an adapter, so turning one on changes no planning. A worker runtime adapter can be registered and checked but cannot be turned on. See [Review work with an adapter](guides/adapters.md#which-one-reviews).

### Renewing a model host client certificate

Who notices: anyone who renews a client certificate on a model host because it may be exposed.

Renewal does not revoke the old certificate. The old one stays accepted until the host confirms the new one or the old one expires. If a certificate is lost or compromised, revoke the machine and enroll it again. See [Certificates](operations/certificates.md) and [Add machines](guides/machines.md#renew-a-certificate).

## Machines

### A step that needs a callable tool connection stays here

Who notices: anyone with a tool connection that has callable tools, and a second machine.

A step that needs such a connection runs only on the controller's machine. It waits for that machine and is never sent to another. Skills with approved scripts and shared folders that do not allow remote use stay local in the same way. See [Add machines](guides/machines.md#what-stays-on-this-machine).

### Memory-only folder copies and swap

Who notices: anyone who asks that a shared folder be copied into memory only.

A step with such a folder goes only to a machine that reports it keeps copies in memory. ForgeCommand does not check whether that machine's swap is encrypted, so a copy held in memory can still reach unencrypted swap. Treat the setting as keeping the copy off disk, and leave the folder out of remote use if swap on the other machine is not protected. See [Answer a decision](guides/answer-a-decision.md).

## Kubernetes

### Pinned image digest is proven only against fake clusters

Who notices: anyone pinning `image.digest` for Kubernetes check Jobs or for steps that run on a cluster.

The controller compares the digest the runtime reports for the running pod with the one you pinned. That comparison has been tested only against fake clusters, not against a real multi-platform image on a real cluster. Set `image.digest` to the digest the runtime reports for the running pod, not the one a registry shows for a multi-platform tag. See [Install on Kubernetes](guides/install-kubernetes.md).

## Work and review

### Publishing stays manual

Who notices: anyone expecting the controller to push finished work.

The controller prints the commands, a person runs them and records that they did, and the controller then checks the remote branch and records the result. It holds no write credentials and does not settle a publication left half done after a crash. See [Use the Review page](guides/review-page.md#approve-for-publishing).

### Checks after integration

Who notices: anyone who relies on the full catalog checks to cover the merged result of ordinary work.

Only environment integration runs the catalog checks again on the integrated result. For ordinary work the checks run on the candidate and are not repeated on the merged tree. Run any check you need on the merged result yourself. See [Use the Review page](guides/review-page.md).

### A review that keeps raising new findings

Who notices: anyone whose request goes through many plans and review rounds.

A review can raise new findings on every round, so a request may never reach acceptance even though the agents did real work. That work stays on branches in the project folder, one per attempt, and the project folder itself can look empty. Cancel the request, then take the work so far as [Take the work so far](guides/ask-for-work.md#take-the-work-so-far) describes. Version 1.1 adds review that converges and a way to deliver work with known issues.

### An agent program that repeats its session id

Who notices: anyone whose agent program gives the same session id to more than one session.

The controller refuses such a run and names the cause in `forgecommand task show`. The default retry rule still tries the attempt again after a minute, and the same agent program fails the same way, so the task can use up its attempts before it stops for you. Fix the agent program so each session gets its own id, then retry the task. See [Read the status](guides/read-status.md).
