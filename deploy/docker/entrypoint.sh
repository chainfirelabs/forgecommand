#!/bin/sh
# ForgeCommand container entrypoint (ECO-D-115 S1): argument-agnostic.
#  1. Check that the state volume exists and is writable.
#  2. Mark the install as packaged and exec the controller as this (non-root) user; no command at all means `serve`.
# This script inspects no command name, argument or ordering and rewrites nothing.  Whether the configuration is seeded is decided by the CLI itself, after it has
# parsed the whole command line (forgecommand.cli._bootstrap_config_seed: serve, upgrade apply and migrate-with-backup only; never restore, --help or anything else).
# No secret is read, written, or logged.
set -eu
root="${FORGECOMMAND_ROOT:-/var/lib/forgecommand}"
umask 077
export FORGECOMMAND_PACKAGED_INSTALL=1     # ECO-D-113: the packaged marker, for every command
export FORGECOMMAND_SEED="${FORGECOMMAND_SEED:-/opt/forgecommand-seed/config}"    # the image's seed directory; a missing one fails a seeded command closed (78)

if [ ! -d "$root" ] || [ ! -w "$root" ]; then
  echo "forgecommand: the state volume $root is missing or not writable by uid $(id -u). Mount a volume owned by that uid (or set the pod fsGroup) so the controller can keep its database there." >&2
  exit 78
fi
if [ "$#" -eq 0 ]; then
  set -- serve
fi
exec forgecommand --root "$root" "$@"
