# Build an offline bundle

Build a bundle on a machine that has the network, then carry it to the machine that will run ForgeCommand. There are two kinds of bundle. Each one is for one kind of install, and neither one contains the agent command-line tool.

## Which bundle for which install

| Install | Bundle | Built with | What it holds |
|---|---|---|---|
| Source-tree install, with network for pip | None | `./install.sh` from a copy of the source | Nothing offline |
| One Linux host, offline | Install bundle | `scripts/build_install_bundle.py` | `RELEASE`, `SHA256SUMS`, `wheelhouse/` |
| Container (Docker or Compose) | Container bundle | `scripts/build_offline_bundle.py build` | `wheelhouse/`, `images/`, `charts/`, `MANIFEST.json`, `SHA256SUMS` |
| Kubernetes (Helm) | Kubernetes bundle | `scripts/build_offline_bundle.py build`, then `scripts/build_install_bundle.py --container-bundle` | An install bundle that also holds `images/` and `charts/` |

The two bundles do not replace each other. The installer refuses a container bundle, because it has no `RELEASE` file. A container install cannot use an install bundle, because it has no image or chart. `install.sh --kubernetes` needs an install bundle that carries the image and the chart, which the next sections and [Build the Kubernetes bundle](#build-the-kubernetes-bundle) describe.

## The agent tool

Install the agent command-line tool separately, on the machine that runs ForgeCommand. It is not in either bundle.

The setup wizard reads the agent's version itself, and ForgeCommand runs work only with an agent tool that has been qualified with your models. You do not need to match a fixed version, but plan the qualification step: it runs with the models, so the agent and the model server should both be ready before you start the wizard. See [Qualify, activate and roll back the agent tool](agent-tool.md#qualify-a-candidate).

## Build the install bundle

Run this in a clean checkout of the source. A clean checkout has no modified, staged or untracked files. The output folder must be new or empty.

```bash
python3 scripts/build_install_bundle.py /path/to/forgecommand-bundle
```

The script builds the ForgeCommand wheel from the last commit. It adds the hash-pinned dependency wheels. If you have them in a folder, pass that folder with `--wheel-source`. Otherwise pip fetches them once, which needs a network connection:

```bash
python3 scripts/build_install_bundle.py /path/to/forgecommand-bundle --wheel-source /path/to/wheels
```

When the build finishes, it prints the digest of `SHA256SUMS` on the line `SHA256SUMS SHA-256: <digest>`, and the exact install command. The installer requires that digest: it refuses a bundle with no `--expected-sha256`. Send the digest to the installer by a separate channel from the bundle. The installer verifies the bundle itself, so you do not need a separate verify step. The bundle does not contain the installer. Carry a copy of the same source commit with it, and run its `install.sh` on the target machine as your own user:

```bash
./install.sh --bundle /path/to/forgecommand-bundle --expected-sha256 "<digest>"
```

The [install guide](install.md#from-a-release-bundle-offline) describes what the installer checks and what it does next.

## Build the container bundle

The container bundle needs three things on the machine that builds it, and the build checks all three before it fetches or writes anything, naming each one that is missing:

- A local Docker daemon with the `buildx` plugin (`docker buildx version` must work).
- `helm`, which packages the chart (`helm version` must work).
- The pinned base image, already pulled. The build never pulls images. Pull the one the Dockerfile names (the `PYTHON_IMAGE` line near its top, `python:3.12-slim@sha256:...`) once, with `docker pull` and that exact reference.

The build works in a scratch folder next to the output folder and moves it into place only when the bundle is complete and verified, so a build that stops leaves no half-written output folder and you can run it again with the same path. It builds from a staged copy of the source, so your checkout is not changed. It needs a network connection only for pip, when you do not pass `--wheel-source`, and for apt while it builds the image.

```bash
python3 scripts/build_offline_bundle.py build /path/to/container-bundle
```

To use wheels you already have, add `--wheel-source`:

```bash
python3 scripts/build_offline_bundle.py build /path/to/container-bundle --wheel-source /path/to/wheels
```

The build prints the SHA-256 of `SHA256SUMS`. Keep it for the next section. Then use the bundle in the [container install](install-container.md#2-load-the-image-from-a-bundle). For Kubernetes, continue with the next section.

## Build the Kubernetes bundle

`install.sh --kubernetes` installs from an install bundle that also carries the controller image and the chart. Build the container bundle first, as above, then build the install bundle from a clean checkout and give it the container bundle:

```bash not-tested=needs-release-bundle
python3 scripts/build_install_bundle.py /path/to/kubernetes-bundle --container-bundle /path/to/container-bundle
```

The script checks the container bundle first, and the build prints the SHA-256 of the new bundle's `SHA256SUMS` and the exact install command. Keep that digest as in [Hand over the digest separately](#hand-over-the-digest-separately). The cluster install is in [Install from an offline bundle](install-kubernetes.md#4-install-from-an-offline-bundle), and a new version is in [Upgrade from a new bundle](install-kubernetes.md#upgrade-from-a-new-bundle).

## Build and pin the controller image

A bundle is not the only way to get the controller image. You can build it from the source folder, which is what a container install without a bundle does, and a Kubernetes install needs the image's digest to pin it.

### Build the image from source

The source folder holds the dependency lock files and `deploy/wheelhouse/MANIFEST.sha256`, but not the wheels. Fetch them first, from the root of the source folder. The command fetches the wheels, builds the one that is locked as a source archive, and checks every wheel against the manifest, so a wheel that does not match stops the command with an error; success prints "wheelhouse written and verified":

```bash not-tested=needs-release-bundle
python3 scripts/build_offline_bundle.py wheels deploy/wheelhouse
```

Then build the image. The base image must already be pulled, because `--pull=false` stops Docker from fetching it:

```bash not-tested=needs-docker
docker build --pull=false -t "<image-name>" .
```

Two build options are sometimes needed. `--build-arg PYTHON_IMAGE=<image>@sha256:<digest>` builds on a different base image. `--network host` lets the build reach the package servers when Docker's default network cannot. It applies to the build only; never run the container with host networking, because the image lets its optional listener bind to any address inside the container's own network, and on the host's network that would be the host's interfaces.

The image pins what it can. The base image is pinned by digest. The Python packages come from the hash-checked wheelhouse. The operating-system packages come from a dated Debian snapshot named by `ARG DEBIAN_SNAPSHOT` in the Dockerfile, so a later rebuild takes the same package versions. The package manager still checks signatures. To adopt newer packages, pass `--build-arg DEBIAN_SNAPSHOT=<YYYYMMDDTHHMMSSZ>`, test, and record the date. A rebuild is not guaranteed to be byte-identical, so before you rely on an image for a release, rebuild it, start it once to check its health, and keep the image digest.

Read the image ID of what you built:

```bash not-tested=needs-docker
docker inspect --format='{{.ID}}' "<image-name>"
```

Use it in the [container install](install-container.md#3-start-the-controller).

### Read the digest to pin for Kubernetes

The chart pins the image with `image.digest`. A digest exists only for an image in a registry, so push the image to a registry that the cluster's nodes can pull from, and name it with that registry's repository, for example `registry.example.test/forgecommand:<tag>`. In the commands, `<image-name>` stands for that name, and for the build above it stands for the name you give the image. Then read the digest of what you pushed:

```bash not-tested=needs-docker
docker push "<image-name>"
IMAGE_DIGEST=$(docker inspect --format='{{index .RepoDigests 0}}' "<image-name>" | cut -d@ -f2)
echo "Image digest: $IMAGE_DIGEST"
```

`IMAGE_DIGEST` holds the whole `sha256:<hex>` value, prefix included. Pass it to Helm unchanged, with `--set "image.digest=${IMAGE_DIGEST}"`. The reference must read `repository[:tag]@sha256:<64 lowercase hex digits>`, with a lowercase path and an optional `host[:port]/` in front.

For an image that came from a bundle, load it first and then read the digest the same way from the image you loaded and pushed.

`image.digest` must equal the digest that the container runtime reports as the pod's `imageID`. This has not been tested on a real container runtime yet. On Kubernetes, pin the digest the runtime reports for the running pod, not the digest a registry shows for a multi-platform tag. If the two differ, every check Job and cluster step is refused until you change the pin to the reported digest. The check Job compares the two exactly and refuses a result from a pod that ran a different image. If a check is refused with "ran a different image than the approved digest", compare your digest with what the cluster reports for a running controller pod:

```bash not-tested=needs-kubernetes
kubectl get pod forgecommand-0 --namespace "<namespace-name>" -o jsonpath='{.status.containerStatuses[0].imageID}'
```

An image loaded straight into a local test cluster, for example with `kind load docker-image`, cannot be pinned: it is not present under its digest, so a pod with `image.digest` set and `image.pullPolicy=Never` stops with `ErrImageNeverPull`. Leave `image.digest` unset for such an image. The chart then resolves the image from its tag, and the check Job, which needs a digest, cannot be used. Do not load an image that way and also pull it from a registry. The node then holds it under two names, the check pod reports the loaded name's digest, and the controller refuses the result.

## Verify a container bundle

Check the bundle on the target machine before you load its image. Pass the digest you were given:

```bash
python3 scripts/build_offline_bundle.py verify /path/to/container-bundle --expected-sha256 "<digest>"
```

Without `--expected-sha256`, the check shows only that the files agree with `SHA256SUMS`. That list is in the bundle, so it proves the bundle is consistent, not who made it.

To update the dependencies of an install that has no network, see [Update dependencies on an air-gapped install](update-dependencies-offline.md). Sign-in codes from an authenticator need no network either; see [Use the authenticator without internet](password-authenticator.md#use-the-authenticator-without-internet).

## Hand over the digest separately

The digest proves which bundle you mean. Send it through a channel the bundle's transport cannot change, such as a signed release note or a message you check by phone. Do not put it in the bundle folder.

To read the digest of a bundle again, run `sha256sum SHA256SUMS` in the bundle folder. It prints the same value the build printed.

A rebuild can give a different digest. Two builds of one commit with the same Python and setuptools give the same digest. A different Python or setuptools version can change the wheel's metadata, so give the digest of the build you actually want the other side to install.

## If something goes wrong

- The install bundle build stops with `The git working tree has changes (modified, staged or untracked files).` The bundle must hold exactly the last commit, and nothing was written. Commit or remove the changes, then run the build again.
- A build stops with `already exists and is not an empty directory` (install bundle) or `is not empty; choose a new directory` (container bundle). A bundle never mixes builds. Name a new or empty output folder.
- The container build says `the container bundle cannot be built yet; nothing was fetched or written. Needed:` and lists what is missing, all at once. It checks `docker buildx version`, `helm version` and the pinned base image. Fix every item listed, then run the build again. [Build the container bundle](#build-the-container-bundle) lists the three needs.
- The same message says `the base image ... cannot be confirmed locally by its pinned digest`. The build never pulls images. Run the `docker pull` it prints, with the exact pinned reference, then build again.
- The image build ends with `The image build failed. It may not be able to reach the package mirror from Docker's default build network.` Run the same command again with `--build-network host`. That option is for the bundle build only. Do not run the container with host networking, as [Build the image from source](#build-the-image-from-source) explains.
- A build says `the download of ... by pip failed, so this is a network or package-index problem, not a build problem`. The machine could not reach the package index through its own pip settings. Fix the network or the settings, or pass `--wheel-source` with a folder of wheels you already have.
- A build says `does not match the SHA-256 in` a lock file, or `the wheels do not match deploy/wheelhouse/MANIFEST.sha256`. A downloaded file or a wheel in your `--wheel-source` folder is not the pinned one, and the build refuses it. Replace the folder's contents with the pinned wheels, or fetch them again without `--wheel-source`.
- `wheelhouse verification failed:` followed by `SHA-256 mismatch`, `missing from the wheelhouse` or `not pinned by the manifest`. The wheelhouse does not match `MANIFEST.sha256`. Fetch it again with the `wheels` command in [Build the image from source](#build-the-image-from-source).
- `verify` prints `FAIL SHA256SUMS does not match the SHA-256 you supplied; this is not the bundle you meant, or it was changed`. Do not use the bundle. Check that you typed the digest from the build, or from [the digest hand-over](#hand-over-the-digest-separately). If it still differs, copy the bundle again or rebuild it.
- `verify` prints `FAIL --expected-sha256 must be 64 hexadecimal characters`. The value you passed is not a digest. Copy the 64 characters from the `SHA256SUMS SHA-256:` line, with no `sha256:` prefix and no spaces.
- `verify` ends with `bundle did NOT verify` and `FAIL` lines such as `<file>: missing`, `<file>: SHA-256 mismatch` or `<file>: present but not listed in SHA256SUMS`, and the exit code is 1. The folder was damaged or changed in transit. Copy it again from where it was built.
- The Kubernetes bundle build says `is not a container bundle folder` or `the container bundle ... does not verify`. Build the container bundle first with `build_offline_bundle.py build`, check it with `verify`, then pass that folder to `--container-bundle`.
