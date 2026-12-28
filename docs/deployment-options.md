# Deployment options

The same ForgeCommand release runs on a single host, in a container, in
Kubernetes, and fully offline. Only packaging and configuration differ.

## Single host

Run `./install.sh` from the source or the offline bundle: it installs
ForgeCommand into its own folder and hands over to the setup wizard, which
writes the configuration, a launcher and a systemd user unit after your yes
(see [Install ForgeCommand](guides/install.md)). The [Workstation
setup](workstation-setup.md) page describes what the wizard runs for you
(`setup inspect`, `plan`, `apply`). `systemd/forgecommand.service` is a
machine-neutral template for people who write the unit by hand.

Controller checks run in a bubblewrap sandbox, which needs unprivileged user
namespaces. On Ubuntu hosts that restrict them, allow them for `bwrap` with an
AppArmor profile like Ubuntu's own `/etc/apparmor.d/flatpak` (the file to save it
as and the commands that load it are in
[Install ForgeCommand](guides/install.md#allow-the-check-sandbox-on-ubuntu-2404-or-later)):

```
abi <abi/4.0>,
include <tunables/global>
profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
  include if exists <local/bwrap>
}
```

The user unit keeps `NoNewPrivileges` but deliberately omits `PrivateTmp`,
`ProtectSystem`, and `ProtectHome`: in a user unit systemd provides those
through a user namespace, which on such hosts forbids the check sandbox.
Check with `forgecommand doctor` that `sandbox.controller_checks` and
`sandbox.worker_network` are HEALTHY.

`setup inspect` needs `--omp-executable` and `--omp-configuration-root`
(absolute paths): the generated `controller.json` must set `omp_executable`
and `omp_configuration_root`, and `setup plan` is refused without them. See
[Workstation setup](workstation-setup.md). Each ACP worker's private runner
directory (its control and inference sockets, token, and state) is created under
`$XDG_RUNTIME_DIR/forgecommand/<controller namespace>` when that directory is
private to your user, with mode 0700, and otherwise in a per-user directory in
`/tmp`. It is removed only after the runner is proven stopped; stale ones can be
cleaned with the `runner_directories` class of
[`gc`](guides/administer-from-the-cli.md#clean-up-old-files). Keep the controller root path short
enough that the socket paths fit the operating system's limit, or the dispatch is
refused with a plain message before any worker starts.

## Container (Docker or Compose)

The `Dockerfile` builds from `python:3.12-slim`, pinned by digest so a moved tag
cannot change the base (to adopt a newer base, pull and test it, then replace the
digest, or override it with `--build-arg PYTHON_IMAGE=...`), and installs
ForgeCommand from a hash-pinned wheelhouse. The image runs as user 10001, needs no write
access outside its state volume (`/var/lib/forgecommand`) and `/tmp`, includes
a health check, and contains no secrets. On first start it seeds a default
configuration only if none exists.

Set the install up with the settings step first (see [Install with Docker Compose](guides/install-container.md#3-start-the-controller)); it writes the `.env` file that plain `docker compose` reads.

```bash
docker compose up -d
```

The Compose file runs the container read-only with all capabilities dropped.
It publishes `127.0.0.1:8766` on the host, which is used only if you enable
the [authenticated listener](guides/setup-wizard.md#turn-the-listener-on-without-the-wizard) with
`FORGECOMMAND_API_LISTEN` (and issue a token first). The listener on a non-loopback
address inside the container is https-only unless you opt in to plain http: the shipped
Compose file leaves `FORGECOMMAND_API_ALLOW_PLAIN_HTTP` empty, and `deploy/compose/settings.sh`
writes `FORGECOMMAND_API_ALLOW_PLAIN_HTTP=1` into `.env` only when you choose
`--allow-plain-http` (the port is published on the host's loopback address only).

The image sets `FORGECOMMAND_ALLOW_UNSPECIFIED_BIND=1`, so the listener may
bind `0.0.0.0` inside the container's own network namespace. What is reachable
from outside is decided by what you publish (Compose `ports`), not by the bind.
Outside a container, binding every interface needs this opt-in or
`--api-allow-unspecified-bind`; otherwise bind one private address.

Building the image installs `git`, `bubblewrap` and `openssh-client` from the Debian mirror; if
the default build network cannot reach it, build with host networking.
The client is there for machines reached over SSH and must be OpenSSH 8.2 or newer (the
base image's is). The client looks up the account it runs as, so the container's user needs a
line in `/etc/passwd` (the image's user 10001 has one); a cluster that runs the pod as another
numeric user must keep one for it, or the client refuses to start.
Inside a default container the check sandbox is unavailable, so changed work
cannot be verified there (see `sandbox.controller_checks` in
[operations](guides/administer-from-the-cli.md)). To let a container run the sandbox, add
the check-sandbox overlay with `sh deploy/compose/settings.sh plan --overlay check-sandbox` (then `apply`), which applies the
seccomp and AppArmor profiles shipped in `deploy/security/` (see the
[Install in a container](guides/install-container.md#4-let-the-checks-run-their-sandbox)).

See [Install in a container](guides/install-container.md) for full build, run, upgrade, and troubleshooting instructions.

## Private-network gateway

When the authenticated listener is enabled, the ForgeCommand controller binds to a loopback address and port (for example, `127.0.0.1:8766`). A reverse proxy (such as nginx or HAProxy) sits on the private network in front, authenticates peers by their address, forwards GET and HEAD requests (plus POST to the exact `/api/v1/intents` endpoint when dashboard actions are enabled, and nothing else), passes the Authorization header and the client address through, and handles TLS termination if needed. The proxy's configuration and deployment belong to whoever runs the proxy, not to ForgeCommand. The proxy forwards requests to the loopback listener only; public traffic never reaches it directly. ForgeCommand never pushes configuration to the proxy and never receives its TLS certificates.

## Kubernetes (Helm)

The chart is in `deploy/helm/forgecommand`.

- One replica only (SQLite has a single writer); the values schema rejects
  more. Kubernetes support is not high availability.
- State lives on a ReadWriteOnce persistent volume.
- By default no RBAC objects and no service-account token: the controller does
  not use the Kubernetes API. Turning on the check Job fallback or Kubernetes
  workers adds a namespace-scoped Role and a projected token for it.
- Non-root, read-only root filesystem, all capabilities dropped, default
  seccomp profile.
- Health checks run `forgecommand health --probe` inside the pod.
- Access is by `kubectl port-forward` to the pod by default. An
  authenticated listener Service can be enabled; it needs no Secret.
  The chart passes `--api-allow-unspecified-bind` explicitly, because the
  bind is confined to the pod's network namespace; the Service and
  NetworkPolicy govern exposure.
- Pin the image by digest with `image.digest=sha256:<64 hex>`, the digest of
  the image you tested and approved. If it is unset the image is resolved from a
  tag, which can be moved, and `helm install` prints a warning in its notes.
- A NetworkPolicy denies inbound traffic by default; outbound rules are
  configurable. Backup and restore Job pods get their own policy that denies
  all ingress and egress, because they only read and write mounted volumes; a
  custom `backup.command` that must reach an off-cluster target needs explicit
  rules in `networkPolicy.jobs.egress.rules`. Enforcement depends on your
  cluster's network plugin.
- Credentials are referenced from existing Secrets; the chart never creates
  them. Each `credentials[].name` becomes a mount directory name, so it must be
  lowercase letters, digits, and hyphens, start and end with a letter or digit,
  and be at most 52 characters (underscores are no longer accepted).
- An init container upgrades the database with `upgrade apply`. Upgrading an
  existing database requires `migration.planDigest`, taken from
  `forgecommand upgrade plan` run with the new image against the volume.
- Optional backup CronJob and restore Job. The restore Job requires
  `restore.confirmDigest` and also one of `restore.expectedSha256` (the
  backup's manifest SHA-256, or the SHA-256 of its `controller.sqlite3`, that
  you recorded when the backup was made; with the database SHA-256 a backup
  holding configuration or documents also needs
  `restore.acceptUnverifiedConfig=true`) or `restore.acceptUnauthenticated=true`, because the Job cannot check
  the backup's authentication code. The chart refuses to render without one.
  `acceptUnauthenticated` restores without that check and prints a warning;
  use it only after you verified the backup another way. See
  [restore authentication](guides/administer-from-the-cli.md#restore-a-backup).

`helm rollback` after a schema migration is unsafe: restore the pre-upgrade
backup with the previous image instead.

See [Install on Kubernetes](guides/install-kubernetes.md) for full install, upgrade, backup/restore, and troubleshooting instructions, and [Helm chart README](../deploy/helm/forgecommand/README.md) for chart values reference.

## Offline and air-gapped

```bash
python3 scripts/build_offline_bundle.py build OUTPUT_DIR
python3 scripts/build_offline_bundle.py verify OUTPUT_DIR
```

The bundle contains the wheelhouse, the container image as a `docker save`
archive, the Helm chart archive, and a SHA-256 manifest. ForgeCommand needs no
internet access at runtime; connections are made only to the endpoints,
machines, and repositories you configure. Sign-in codes from an authenticator
also work offline; see
[Use the authenticator without internet](guides/password-authenticator.md#use-the-authenticator-without-internet).

This is the container bundle, used by the container and Kubernetes installs. It
is not the install bundle, which the one-host installer uses; see
[Build an offline bundle](guides/offline-bundle.md) for which bundle is for which
install, how to verify each one, and how the agent tool is qualified (no fixed version is required).
