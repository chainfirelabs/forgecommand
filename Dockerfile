# ForgeCommand controller image.  Build from the repository root:
#   docker build --pull=false -t forgecommand:<tag> .
# The build installs Python dependencies only from deploy/wheelhouse (hash-checked, --no-index); the repository holds the lock files and
# MANIFEST.sha256 but not the wheels: fetch them first with `python3 scripts/build_offline_bundle.py wheels deploy/wheelhouse` (a plain `pip download` leaves pyrsistent out, and the check below then fails).
# The only network use is apt for git, bubblewrap, ca-certificates and openssh-client in the runtime stage.
# Pinned by digest (python:3.12-slim on Debian trixie, first committed 2026-10-18) so a moved tag cannot change the base.  Release step (docs/development/releases.md):
# pull the current python:3.12-slim, test it, replace the digest here, and write its date and its Python version (`docker run --rm IMAGE python --version`) next to it.
# The digest below is Python 3.12.16 (pinned 2026-12-01 by scripts/refresh_dependencies.py).  To adopt a newer base by hand,
# replace the digest; `docker build --build-arg PYTHON_IMAGE=...` overrides it explicitly.
ARG PYTHON_IMAGE=python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

# ---- stage 1: build the forgecommand wheel and an offline-installed virtualenv
FROM ${PYTHON_IMAGE} AS build
WORKDIR /src
COPY deploy/wheelhouse/ /wheelhouse/
RUN cd /wheelhouse && sha256sum --check --strict MANIFEST.sha256
RUN python -m pip install --no-index --find-links /wheelhouse --require-hashes -r /wheelhouse/build.lock
COPY pyproject.toml LICENSE NOTICE THIRD-PARTY-NOTICES.md ./
COPY bin/ bin/
COPY src/ src/
# ECO-D-118: with SOURCE_DATE_EPOCH set (the bundle build passes the commit time) CPython writes checked-hash .pyc files (PEP 552): reproducible, and
# valid whatever the source mtimes; it is declared before the wheel build so the wheel's zip entry times follow it too.  Unset, the build is unchanged (timestamp pycs).
ARG SOURCE_DATE_EPOCH
RUN python -m pip wheel --no-index --no-build-isolation --no-deps --wheel-dir /dist .
RUN python -m venv --without-pip /opt/forgecommand \
 && python -m pip --python /opt/forgecommand/bin/python install --no-index --find-links /wheelhouse --require-hashes -r /wheelhouse/runtime.lock \
 && python -m pip --python /opt/forgecommand/bin/python install --no-index --no-deps /dist/forgecommand-*.whl
COPY config/ /src/config/
COPY deploy/docker/make_seed.py /src/make_seed.py
RUN /opt/forgecommand/bin/python /src/make_seed.py /src/config /seed

# ---- stage 2: runtime
FROM ${PYTHON_IMAGE} AS runtime
# FC-38.1 (D-200): who made the image and under what terms.  ForgeCommand is Apache-2.0; the image's licence label names that SPDX identifier.
LABEL org.opencontainers.image.title="ForgeCommand" \
      org.opencontainers.image.description="ForgeCommand by ChainFire Labs: a controller that turns plain-English requests into checked work for coding agents, with every change held for human review." \
      org.opencontainers.image.vendor="ChainFire Labs" \
      org.opencontainers.image.url="https://chainfirelabs.com" \
      org.opencontainers.image.licenses="Apache-2.0"
# FC-37.4 (D-107): the packages below come from a dated Debian snapshot, so a rebuild later asks for the same package versions.  Statically pinned, built
# once (2026-12-01, with git 1:2.47.3-0+deb13u1, bubblewrap 0.12.0-1~deb13u1, openssh-client 1:10.0p1-7+deb13u4, ca-certificates 20250419+deb13u1): the snapshot suites
# for the base image's codename (trixie, trixie-updates, trixie-security) were fetched with their signatures verified.  Byte-identical rebuilds are NOT claimed.
# The signature checks stay on: only the archive address changes, and the snapshot's Release files are signed by the same Debian keys.  Their "valid until"
# date is long past, so that one date check is switched off.  To adopt newer packages, change the date (`docker build --build-arg DEBIAN_SNAPSHOT=...`), test,
# and record it.  The address is http because ca-certificates is not installed yet.  If build containers cannot resolve snapshot.debian.org, build with
# `--network host` (for the build only; never run the image that way).
# The snapshot date is 2026-12-13.  The upgrade step after `apt-get update` brings every package already in the base image up to that snapshot, so the base's
# own packages match the ones installed here.  The versions named in the first comment line are from the first build; the image build records the versions it installs.
ARG DEBIAN_SNAPSHOT=20261213T000000Z
RUN . /etc/os-release \
 && rm -f /etc/apt/sources.list /etc/apt/sources.list.d/debian.sources \
 && printf 'deb http://snapshot.debian.org/archive/debian/%s/ %s main\ndeb http://snapshot.debian.org/archive/debian/%s/ %s-updates main\ndeb http://snapshot.debian.org/archive/debian-security/%s/ %s-security main\n' \
      "$DEBIAN_SNAPSHOT" "$VERSION_CODENAME" "$DEBIAN_SNAPSHOT" "$VERSION_CODENAME" "$DEBIAN_SNAPSHOT" "$VERSION_CODENAME" > /etc/apt/sources.list \
 && printf 'Acquire::Check-Valid-Until "false";\n' > /etc/apt/apt.conf.d/10-snapshot
RUN apt-get update \
 && apt-get -y --no-install-recommends upgrade \
 && apt-get install -y --no-install-recommends git bubblewrap ca-certificates openssh-client \
 && rm -rf /var/lib/apt/lists/* \
 && rm -rf /var/log/apt /var/log/dpkg.log /var/cache/ldconfig/aux-cache \
 && groupadd --gid 10001 forgecommand \
 && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /var/lib/forgecommand --shell /usr/sbin/nologin forgecommand \
 && install -d -o 10001 -g 10001 -m 0700 /var/lib/forgecommand \
 && install -d -o 10001 -g 10001 -m 0700 /var/lib/forgecommand-projects
# FC-41.3d10: the python base installs its interpreter under /usr/local/bin only, but the ACP relay and the executable allow-list use the fixed trusted
# path /usr/bin/python3.  The symlink makes that path resolve to the base interpreter, and the build runs it, so a base without one fails here.  The relay
# runs isolated (-I -S, no site-packages) and the sandbox binds /usr read-only, so /usr/local is visible inside it.
RUN ln -s /usr/local/bin/python3 /usr/bin/python3 && /usr/bin/python3 -I -S -c pass
# RC-S5i: the worker sandbox has no loader cache (no /etc/ld.so.cache), so the interpreter above starts there only if its shared library sits in the system
# library folder the loader searches by default.  The base keeps it under /usr/local/lib, which the loader does not search without a cache; a copy here is.
RUN cp -p /usr/local/lib/libpython3.12.so.1.0 /usr/lib/x86_64-linux-gnu/libpython3.12.so.1.0
# R14-DEP-APPLY-2: the base image's own pip is not used here (the application's environment above was made --without-pip and is filled in the build stage),
# and the scanner reports advisories against the pip the base ships.  Removing it with itself takes its package, its metadata and its command-line entry
# points and nothing else; the build fails if it is still importable.  The build stage keeps its pip.
RUN python -m pip uninstall -y pip \
 && ! python -c "import pip" 2>/dev/null
COPY --from=build /opt/forgecommand /opt/forgecommand
COPY --from=build /seed /opt/forgecommand-seed/config
COPY deploy/docker/entrypoint.sh /usr/local/bin/forgecommand-entrypoint
# FC-41.3 (D2): the one explicit signal that this is the controller image; the setup wizard reads it (exactly "1") to keep its state on the volume and to hand
# restarts to the host instead of running systemctl.  Nothing is guessed from /.dockerenv or cgroups.
ENV PATH=/opt/forgecommand/bin:/usr/local/bin:/usr/bin:/bin \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    FORGECOMMAND_ROOT=/var/lib/forgecommand \
    FORGECOMMAND_CONTAINER=1
# The optional authenticated listener binds inside the container network namespace;
# publishing (Compose ports, Kubernetes Service) decides what is reachable.
# WARNING: this lets the listener bind every address of the network it runs in.  That is safe only in a container's own network namespace.  With
# `--network host` (or Kubernetes `hostNetwork: true`) it would listen on the host's own interfaces: never combine the two.
ENV FORGECOMMAND_ALLOW_UNSPECIFIED_BIND=1
USER 10001:10001
WORKDIR /var/lib/forgecommand
VOLUME ["/var/lib/forgecommand", "/var/lib/forgecommand-projects"]
# Only the authenticated listener's port is published; the dashboard's 8765 binds the container's loopback and could never answer.
EXPOSE 8766
# Exec probe: read-only database check plus a live controller owning the lock.  No network call.
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
  CMD ["forgecommand", "--root", "/var/lib/forgecommand", "health", "--probe", "--require-controller"]
ENTRYPOINT ["/usr/local/bin/forgecommand-entrypoint"]
CMD ["serve"]
