# Certificates: what ForgeCommand holds, and how to renew or replace one

ForgeCommand keeps a small set of certificates for the machines and model servers it talks to. This page says what each one is, when it runs out, what stops working if it does, and how to renew or replace it. Every change is a plan first, then a confirmation tied to the plan's digest, and every confirmation is written to an audit record.

## The certificates

Run `forgecommand certificates list` to see them. The first column is the id.

| Id | What it is | Where it lives (under the controller's state folder) | Who issues it | Lifetime |
|---|---|---|---|---|
| `machine-ca` | The machine authority. It signs every machine certificate. | `state/machine-ca/` | This controller, on first use | 10 years |
| `listener` | The worker listener's server certificate. Workers check it against the machine authority. | `state/machine-ca/listener.crt` | This controller | 90 days |
| `inference-client:<machine id>` | This controller's client certificate for one model host (a machine that runs a model server). | `state/machine-ca/inference-clients/<machine id>.pem` | This controller | 30 days |
| `front:<machine id>` | The TLS certificate of one model host's front. The list shows the newest one on record. | `state/machine-ca/inference-fronts/<machine id>.json` | This controller signs it when that host's worker asks | 30 days |
| `pin:<sha256>` | A certificate this controller trusts for a model server it does not run (a pin). The id is the sha256 of the certificate. | `state/inference-trust/<sha256>.pem` | The model server's owner, not ForgeCommand | Whatever the server's certificate has |

The state folder is the controller root: `~/.local/state/forgecommand` for a standard install, or whatever `--root` names. The authority's private key is in `state/machine-ca/` and is never part of a backup. Before you move or restore a state folder, copy `state/machine-ca/` by hand (the container restore command does it for you, see [Restore](../guides/install-container.md#restore); for Kubernetes see [Restore by hand](../guides/install-kubernetes.md#by-hand-expert)).

## The states

| State | Meaning |
|---|---|
| OK | More than a third of the certificate's whole life is left. |
| RENEW SOON | Less than a third of its life is left. |
| EXPIRED | Its end date has been reached. |
| UNREADABLE | The file is there but cannot be read safely (for example it is a link or damaged). The list names the file and never skips it. Inspect or replace that file. |

A certificate that has not been made yet shows as NOT CREATED YET. That is normal for an authority that has not been needed.

## What breaks when one expires

| Id | When it expires |
|---|---|
| `machine-ca` | Every enrolled machine and every model host stops trusting this controller's certificates. Recovery is to revoke the machines and enroll them again. It is not renewed from here. |
| `listener` | Workers can no longer verify the listener. Renew it before it ends. |
| `inference-client:<machine id>` | The controller can no longer present itself to that model host's front, so requests to that host fail. |
| `front:<machine id>` | Connections to that model host fail verification. The worker on that host renews it while its inference grant is current. |
| `pin:<sha256>` | The server's own certificate has ended, so the controller still trusts a certificate that the server no longer presents correctly, or refuses it. Replace the pin from the certificate the server shows now, after you have checked it. |

## Look at the certificates

```bash
forgecommand certificates list
```

It shows each certificate's subject, sha256, expiry, days left and state, and ends with the commands for anything that needs attention. It changes nothing.

## Renew a certificate this controller issued

Only `listener` and `inference-client:<machine id>` are renewed here.

```bash
forgecommand certificates renew listener --plan
```

The plan shows what changes and what keeps working, and prints a digest. Nothing is changed. The plan command exits with status 4, which means a confirmation is needed.

```bash
forgecommand certificates renew listener --confirm DIGEST --actor your-name
```

Use the digest the plan printed. The digest covers the id, the current fingerprint and the current expiry, so if the certificate changed since you made the plan, the confirmation is refused and you plan again. The change is recorded as the account that owns the controller's state folder. `--actor` is a short label kept beside it in the history (letters, digits and `. _ @ -`). A renewal makes a new key and certificate for the same names. The listener's is valid for 90 days, an inference client's for 30. The old file is replaced in one step. The audit record is written as `pending` before anything changes, then completed with the new fingerprint (or marked `failed`), in its own folder under `.runtime/certificate-changes/` in the controller root (named with the time, the first 12 characters of the plan digest and a random suffix, so two confirmations never share one).

An inference client for a host named `model-server-1` is renewed with `forgecommand certificates renew inference-client:model-server-1 --plan`.

### Renewing an inference client: staged, then active

An inference client's renewal does not replace the certificate in use. The new key and certificate are *staged* beside it, and the confirmation says so, with the new certificate's serial and fingerprint. The staged certificate becomes active when the model host's front confirms it at the worker's next report, normally within about a minute. Until then the current certificate keeps working. After the switch, the front still accepts the old certificate for 120 seconds, so connections opened just before the switch can finish; after that it refuses it.

While a renewal waits, `forgecommand certificates list` shows it on that host's `inference-client:<machine id>` row as `renewal staged, waiting for the model host`, with the staged certificate's expiry. A second renewal is refused while a good staged one waits (`RENEW_WAITING`). The audit record of the confirmation records `staged` and the staged fingerprint; the switch itself is recorded as a machine event.

If the row still says `renewal staged` after a few minutes, the model host's worker is not reporting, or is too old to confirm a staged certificate. Check it:

```bash
forgecommand machine show --machine-id model-server-1
forgecommand certificates list
```

There is no option to force the switch. A host that never confirms keeps using the old certificate until that one can no longer be used (for example it expires). The controller then makes the staged certificate active by itself, and the machine event gives the reason `active certificate unusable`. Requests to that host can be refused until its worker reports again.

Renewal is not revocation. The front has no list of withdrawn certificates, so renewing does not withdraw the old one: it stays accepted until the host confirms the new one. If you think an inference client's key has leaked, renewal is not enough, and neither is revoking the machine: the front on that host keeps accepting the last certificate it was told about. Withdraw it by hand:

1. On the model host, stop its worker, which also stops the front: stop its service, or remove it with `forgecommand-worker reset --plan` and then `--confirm` with the digest the plan prints (see [Install](../guides/install.md)).
2. On the controller, take the host's access away with `forgecommand machine revoke`.
3. Enroll the host again, which issues a new inference client.

Requests to that host fail from step 1 until it is enrolled again.

### Ids that are not renewed here

| Id | What the command says, and what to do |
|---|---|
| `machine-ca` | "The machine authority is not renewed from here." Every enrolled machine and every model host trusts this one authority, so replacing it would make every one of them enroll again. Leave it. If the machine authority has expired, enrolling is refused and enrolled machines stop trusting new certificates; check the machine's clock first, since a wrong clock looks the same. Replacing an expired authority is a later feature: there is no workflow for it yet. If it is truly lost or its key was exposed, follow "If the machine authority key was exposed" below. |
| `front:<machine id>` | "... is a model host's own certificate, and this controller only signs it when the model host's worker asks." The worker on that host renews it over its report route while its grant is current. Check that the worker on that host is running and that its inference grant is current (`forgecommand machine show`), then run `certificates list` again. |
| `pin:<sha256>` | "... is a certificate this controller trusts, not one it issued." It is replaced, not renewed (next section). |
| `cluster-pin:<cluster>:v<version>:<sha256>` | "... is a certificate pinned in a cluster's configuration, not one this controller issued." It is not replaced here: add a new configuration version with the server's new certificate (`forgecommand certificates cluster-pin CLUSTER_ID --endpoint ADDRESS:PORT --pem FILE --plan`, then `--confirm`), then check it (`forgecommand cluster check --cluster-id ID`). See the next section. |

## Replace a pinned certificate

When a model server gets a new certificate, replace the pin. You say how to trust the new certificate by giving exactly one of these, the same anchors as `forgecommand setup endpoint add`:

| Flag | Use it when |
|---|---|
| `--fingerprint SHA256` | You read the new certificate's sha256 fingerprint on the server's own console. This is the recommended way. |
| `--pem FILE` | You have a file with the server's new certificate (PEM), copied from the server. |
| `--ca-pem FILE` | The pin is an authority pin: a file with the certificate authority (PEM) that signs the server's certificate. |
| `--discover --accept-first-use` | You accept that the first certificate the server shows is unverified, and you will compare its fingerprint with the one on the server's console before you confirm. Prefer `--fingerprint`. |

```bash
forgecommand certificates replace pin:SHA256 --fingerprint NEW_SHA256 --plan
forgecommand certificates replace pin:SHA256 --fingerprint NEW_SHA256 --confirm DIGEST --actor your-name
```

Use the same anchor flag in both commands. The plan connects to the server, shows the old and the new certificate and every entry in `config/controller.json` that uses the old pin, and prints a digest. Check the new fingerprint against the server's console before you confirm.

On confirm, the new trust file is installed, every `tls` entry that used the old pin is rewritten (with a backup, put back if the configuration does not load), and the old trust file is kept. The backup is `controller.json.before` in the audit record's folder. A pin for a server certificate is replaced with `--fingerprint`, `--pem` or `--discover`; an authority pin is replaced with `--ca-pem`. Changing from one kind to the other is refused.

The command refuses, and changes nothing, when the server presents the certificate that is already pinned, when no entry uses the pin, or when the entries that use it do not present the same certificate.

### Add or rotate a pinned in-cluster model server certificate

A cluster configuration can pin a model server's certificate in the endpoint's `tls` entry. `certificates renew` and `certificates replace` do not change it. `forgecommand certificates cluster-pin` makes the new configuration version for you.

1. Copy the model server's certificate (PEM, the certificate only, never the key) to this machine, for example `model-server-1.pem`. To trust an authority instead, copy the authority's certificate.
2. Plan the change. Nothing is changed; the command prints the digest and exits 4: `forgecommand certificates cluster-pin example-cluster --endpoint 10.0.0.5:8443 --pem model-server-1.pem --plan`. Use `--ca-pem authority.pem` to trust an authority, or `--discover --accept-first-use` to read the first certificate the server shows. Discovery needs a route from this machine to the address, and you must then check the fingerprint on the server's console. Give exactly one of `--pem`, `--ca-pem` or `--discover`. The address and port are the ones in the cluster's configuration (`forgecommand cluster show --cluster-id example-cluster`).
3. Read the plan: the cluster, its current version, the old and new certificate digests, and whether `insecure_network` becomes false (it does when every endpoint then has `tls`).
4. Create the new configuration version: `forgecommand certificates cluster-pin example-cluster --endpoint 10.0.0.5:8443 --pem model-server-1.pem --confirm DIGEST --actor your-name --reason "rotated the model server certificate"`. A version that landed since the plan is refused; plan again.
5. Check the new version. The cluster gets no new steps until it passes, and the check's probe makes a verified TLS handshake to each TLS endpoint: `forgecommand cluster check --cluster-id example-cluster`
6. Confirm with `forgecommand certificates list` and `forgecommand doctor`. `certificates list` shows a `cluster-pin:<cluster>:v<version>:<sha256>` row for the pin, and `doctor` should not report `inference.cluster_network` as DEGRADED.

A changed configuration version gets no new steps until it is checked and passes its test job. A rotation therefore needs the new certificate on the server and the new version both ready in one window. Between the server's change and the passing check, steps that reach that server fail the certificate check, because the old pin no longer matches. A `ca_pem_sha256` entry avoids this: the server can move to a new certificate from the same authority with no configuration change, provided the new certificate still names the endpoint's address.

## If the machine authority key was exposed

`<runtime>/state/machine-ca/authority.key` signs every machine's and every job's certificate, so whoever holds a copy (a copied state directory or disk image) can make certificates this controller's worker listener trusts. There is no guided replacement yet; these steps replace the authority with the commands that exist:

1. Revoke every enrolled machine so the controller refuses their certificates: `forgecommand machine list`, then for each one `forgecommand machine revoke --machine-id "<machine-id>" --actor "<your-name>" --reason "authority key exposed"`. Skip a row marked `Kubernetes cluster`: a Kubernetes cluster is not revoked. It holds no certificate of its own, and each of its pods holds a certificate for one step only.
2. Pause new work with `forgecommand pause`. Let the steps that are running finish, or cancel their tasks with `forgecommand task cancel "<task-id>"`.
3. Stop the controller, then move the `machine-ca` folder out of the state directory to storage only you can read (keep it as a record; do not delete it until the new authority works). The folder also holds the listener's certificate and this controller's client certificate for each model host, so everything the old authority issued to this controller leaves with it. Nothing needs renewing.
4. Start the controller, then let work start again with `forgecommand resume`. The first enrollment or the first new Kubernetes pod creates a new authority with a new fingerprint, and the listener and each model host's client certificate are issued again by it on first use. New Kubernetes pods trust the new authority by themselves: each pod is told its fingerprint when it starts. If a machine is still enrolled, the controller says so and creates nothing: revoke it (step 1) and start again.
5. Enroll every machine again under a new machine ID (for example `example-machine-2`; a revoked machine's ID cannot be used again): `forgecommand machine code create --machine-id "<new-machine-id>"`, then on the machine remove the old worker ([Remove ForgeCommand](../guides/install.md#remove-forgecommand)) and enroll it with the new code, as the [machines guide](../guides/machines.md) describes. For a model host, also give it a telemetry grant under its new ID and move each of its model servers to it with `forgecommand setup endpoint tls "<endpoint-id>" --machine "<new-machine-id>" --plan` and the `--confirm` it prints ([Use a model host's secure front](../guides/administer-from-the-cli.md#use-a-model-hosts-secure-front-and-set-its-client-certificate)). This step is for enrolled machines only: a Kubernetes cluster keeps its ID and needs nothing.
6. Check: `forgecommand certificates list` shows the `machine-ca` row with the new fingerprint and no `inference-client:` row for an old machine ID, and `forgecommand doctor` reports no certificate problem.

Work that needs an enrolled machine waits from step 1 until that machine is enrolled again. Work for a Kubernetes cluster waits only from step 2 to step 4.

## On the Admin page

The Admin page has a Certificates card. It shows the same rows and states as `certificates list`. A person who is an administrator in an active admin session sees one button on a row where the change is allowed:

- **Renew** on `listener` and `inference-client:<machine id>` rows.
- **Replace** on `pin:<sha256>` rows. The page takes only a fingerprint. To replace from a PEM file, a CA PEM or by discovery, use the command.

Selecting a button shows the plan; you confirm it by its digest, and the change is audited with your name. Rows for the authority and model-host fronts have no button. An expired or unreadable certificate also appears at the top of the page, with the command that deals with it. If the controller is not running in the page's process, the card says so and tells you to run the command at the workstation.

## By install type

The commands are the same everywhere. What differs is where the state is.

- **Standard install (command line).** Run the commands as the user that runs the controller. The state is `~/.local/state/forgecommand`; use `--root PATH` for another controller.
- **Docker.** The state is the `forgecommand-state` volume, mounted at `/var/lib/forgecommand`. The authority is `/var/lib/forgecommand/state/machine-ca/`. Run the command in the container with `--root /var/lib/forgecommand`, the same way the container guide runs `forgecommand --root /var/lib/forgecommand doctor`, for example `forgecommand --root /var/lib/forgecommand certificates list`. Keep the volume: removing it removes the authority.
- **Kubernetes.** The state is the pod's state volume (the `state-forgecommand-0` PersistentVolumeClaim), mounted at `/var/lib/forgecommand`. Run the command in the pod the way the guide runs its other commands (`kubectl -n "$NAMESPACE" exec forgecommand-0 -- forgecommand --root /var/lib/forgecommand certificates list`). When you restore to a new volume, copy `state/machine-ca/` from the old one by hand (see [Restore by hand](../guides/install-kubernetes.md#by-hand-expert)).

A renewed `listener` certificate needs no restart: the running controller checks the listener's certificate every 6 hours and loads a changed one, so new connections get it from then on. To load it at once, restart the controller (in Kubernetes, the pod). After a renewal, run `forgecommand certificates list` and check the new fingerprint.
