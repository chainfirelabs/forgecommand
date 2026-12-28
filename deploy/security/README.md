# Check-sandbox security profiles

Controller-owned required checks run candidate code inside a bubblewrap sandbox. A default container or pod cannot build that sandbox: the default seccomp profile withholds `clone` with namespace flags, `unshare`, `mount` and `pivot_root`, the default AppArmor profile denies `mount` and (on hosts that restrict it) user namespaces, and the runtime masks `/proc`. These profiles allow just what bubblewrap needs. They are opt-in; the default Compose file and Helm chart do not use them.

| File | For | What it changes |
|------|-----|-----------------|
| `seccomp/forgecommand-check-sandbox.json` | Docker, Compose, Kubernetes (`Localhost`) | Docker's default allow-list, flattened to the portable OCI format for a container that holds no capabilities, plus exactly `clone`, `unshare`, `mount`, `umount2` and `pivot_root`. `clone3` still answers "not implemented" so libc falls back to `clone`. `setns`, `bpf`, kernel modules, `reboot`, `chroot`, `sethostname` and the other calls Docker withholds stay denied. |
| `apparmor/forgecommand-check-sandbox` | Docker and nodes that enforce AppArmor | Docker's `docker-default` profile with `userns`, `mount` and `pivot_root` allowed instead of `deny mount`. Writes to `/proc`, `/proc/sysrq-trigger`, `/proc/kcore`, most of `/sys` and similar stay denied. |

The seccomp profile is derived from the Docker (moby) default profile, `moby/profiles` `seccomp/default.json` at commit `6fe7deb` (Apache-2.0). When Docker publishes a newer default, regenerate: take the new default, drop the entries that only apply with a capability the container does not hold, drop the `clone` argument filters, keep the `clone3` "not implemented" entry, and append one allow entry with the five names above. `tests/test_packaging.py` (`SecurityProfileStaticTests`) checks that nothing else was widened.

A profile applies to the whole container, so every process in it, not only the check runner, may create user namespaces and mount inside them. Capabilities stay dropped, the root stays read-only and `no-new-privileges` stays on, but use the profiles only for containers that run checks, and keep the host kernel patched. Bubblewrap also mounts a private `/proc`, which the kernel allows only when `/proc` is not masked: Docker needs `--security-opt systempaths=unconfined` and Kubernetes needs `procMount: Unmasked` with a pod user namespace (`hostUsers: false`). The Compose override and the Helm values set those for you.

## Docker and Compose

Load the AppArmor profile once per host (root; it changes host security policy):

```bash
sudo apparmor_parser -r -W deploy/security/apparmor/forgecommand-check-sandbox
```

Then start with the override (the seccomp profile is passed by path; Compose reads and inlines it):

```bash
docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.check-sandbox.yaml up -d
```

On a host without AppArmor, or when you cannot load the profile, set `FORGECOMMAND_APPARMOR_PROFILE=unconfined` (relaxes only AppArmor). Details: [Install in a container](../../docs/guides/install-container.md#check-sandbox).

## Kubernetes

The Kubernetes setup (`forgecommand setup kubernetes`, answer `pod-profile`) puts the profile on the nodes of a kind cluster itself, and for any other cluster shows the one command to run on each node. Under the hood it copies the seccomp profile to every node that can run the controller pod and sets the Helm value:

```bash
sudo install -D -m 0644 deploy/security/seccomp/forgecommand-check-sandbox.json \
  /var/lib/kubelet/seccomp/forgecommand/check-sandbox.json
helm upgrade forgecommand ./deploy/helm/forgecommand --reuse-values \
  --set security.checkSandbox.profile=forgecommand/check-sandbox.json
```

This needs a cluster with user-namespace pods. Where that is not available, use the Job fallback (`verification.jobFallback.enabled=true`) instead. Details: [Install on Kubernetes](../../docs/guides/install-kubernetes.md#cluster-checks).

## Removing

Start without the override or without `security.checkSandbox.profile`. To unload the AppArmor profile: `sudo apparmor_parser -R deploy/security/apparmor/forgecommand-check-sandbox`.
