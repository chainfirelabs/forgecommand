#!/usr/bin/env bash
# CI gate: install the tools the suite needs, then run the full deterministic suite.
# CI_GATE_ARGS (optional) is passed through to scripts/run_tests_parallel.py, e.g. a few module names.
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT="$PWD"

# The tests create controller state in temporary folders, and ForgeCommand accepts controller state only on ext4,
# XFS or Btrfs.  A job container's /tmp is usually overlayfs, so TMPDIR goes on the job's build volume, under
# CI_BUILDS_DIR, when the runner sets it.  A runner that does not set it (the GitHub workflow) gets a folder in the
# system temporary folder: TMPDIR, or /tmp.  If CI_BUILDS_DIR is set but is not a writable folder, the folder goes in
# the checkout.  Its filesystem is checked before anything is installed.  The names are short because socket paths
# under TMPDIR must fit in 107 bytes.
GATE_TMP_WARN=""
if [ -z "${CI_BUILDS_DIR:-}" ]; then
  SYSTEM_TMP="${TMPDIR:-/tmp}"
  GATE_TMP="$(mktemp -d "${SYSTEM_TMP%/}/fc.XXXXXX")"
  GATE_CEILING=""
elif [ -d "$CI_BUILDS_DIR" ] && [ -w "$CI_BUILDS_DIR" ]; then
  GATE_TMP="$(mktemp -d "${CI_BUILDS_DIR%/}/fc.XXXXXX")"
  GATE_CEILING=""
  # 107 is runner_dirs.SUN_PATH_LIMIT.  tests/test_runner_dirs.py puts up to 82 characters below TMPDIR:
  # /tmpXXXXXXXX (12), /tmp (4), /forgecommand-acp-<four-digit uid>-<12 hex> (35), /runner-attempt-t1 (18) and
  # /control.sock (13).  The module homes of --module-home (/hXXXXXXXX, 10) are shorter than that.
  GATE_TMP_MAX=$((107 - 82))
  if [ "${#GATE_TMP}" -gt "$GATE_TMP_MAX" ]; then
    GATE_TMP_WARN="gate.sh: warning: the test folder path is ${#GATE_TMP} characters long, more than $GATE_TMP_MAX, so socket tests may fail."
  fi
else
  # The name .pytest_cache is one that ruff and the tests that copy the whole checkout already leave out.
  mkdir -p "$ROOT/.pytest_cache"
  [ -e "$ROOT/.pytest_cache/.gitignore" ] || echo '*' >"$ROOT/.pytest_cache/.gitignore"
  GATE_TMP="$(mktemp -d "$ROOT/.pytest_cache/fc.XXXXXX")"
  # Without this, git run in a test's temporary folder would find the checkout above it.
  GATE_CEILING="$ROOT/.pytest_cache"
fi
trap 'rm -rf "$GATE_TMP" || true' EXIT
GATE_FS="$(stat -f -c %T "$GATE_TMP")"
echo "gate.sh: test folder $GATE_TMP, filesystem type: $GATE_FS"
case "$GATE_FS" in
  ext2/ext3 | ext4 | xfs | btrfs) ;; # stat prints ext2/ext3 for ext4
  *)
    echo "gate.sh: the folder for test state is on $GATE_FS. ForgeCommand refuses controller state there by design, so the runner needs a build volume on ext4, XFS or Btrfs." >&2
    exit 1
    ;;
esac
if [ -n "$GATE_TMP_WARN" ]; then echo "$GATE_TMP_WARN" >&2; fi

export DEBIAN_FRONTEND=noninteractive
# The install goes through whatever proxy the site configured in HTTP_PROXY/HTTPS_PROXY.
if [ "$(id -u)" -eq 0 ]; then SUDO=""; else SUDO="sudo"; fi
if [ -n "${HTTP_PROXY:-}" ]; then
  printf 'Acquire::http::Proxy "%s";\nAcquire::https::Proxy "%s";\n' "$HTTP_PROXY" "${HTTPS_PROXY:-$HTTP_PROXY}" | $SUDO tee /etc/apt/apt.conf.d/99ci-proxy >/dev/null
fi
$SUDO apt-get update -q
$SUDO apt-get install -y -q --no-install-recommends \
  git curl ca-certificates openssl nodejs socat bubblewrap openssh-client openssh-server iproute2 qrencode poppler-utils acl util-linux
# setuptools is the build backend for the tests that build the wheel without build isolation (no network later).
python3 -m pip install --quiet --disable-pip-version-check "jsonschema>=4.10,<5" "ruff==0.17.3" \
  "cryptography>=41,<50" "PyYAML>=6,<7" "setuptools>=68"

# Pinned helm (the version the suite passes with), read from scripts/ci/tool-pins.json, the one file that
# also pins the vulnerability scanner. Downloaded through the job proxy (curl honours HTTP_PROXY/HTTPS_PROXY,
# still set here) and verified against the pinned SHA256 before extraction.
read -r HELM_VERSION HELM_URL HELM_SHA256 < <(python3 -c 'import json,sys; t = json.load(open(sys.argv[1]))["tools"]["helm"]; print(t["version"], t["url"], t["sha256"])' "$ROOT/scripts/ci/tool-pins.json")
HELM_DIR="$(mktemp -d)"
curl --fail --silent --show-error --location --output "$HELM_DIR/helm.tar.gz" "$HELM_URL"
if ! echo "$HELM_SHA256  $HELM_DIR/helm.tar.gz" | sha256sum -c - >/dev/null 2>&1; then
  echo "gate.sh: HELM_CHECKSUM_MISMATCH: $HELM_URL does not match the pinned SHA256 $HELM_SHA256" >&2
  exit 1
fi
tar -xzf "$HELM_DIR/helm.tar.gz" -C "$HELM_DIR" linux-amd64/helm
# FORGECOMMAND_HELM_INSTALL_DIR: the folder helm is installed into (default /usr/local/bin); it goes first on PATH.
HELM_INSTALL_DIR="${FORGECOMMAND_HELM_INSTALL_DIR:-/usr/local/bin}"
$SUDO install -m 0755 "$HELM_DIR/linux-amd64/helm" "${HELM_INSTALL_DIR%/}/helm"
rm -rf "$HELM_DIR"
export PATH="${HELM_INSTALL_DIR%/}:$PATH"
helm version

# A pipeline checkout is detached with no local main, and tests/test_pre_push_check.py diffs against it.
# Before the checkout is handed to the unprivileged account, create main from
# origin/main when that ref exists, else from HEAD. No fetch.
if ! git -c safe.directory="*" -C "$ROOT" rev-parse --verify --quiet refs/heads/main >/dev/null; then
  if git -c safe.directory="*" -C "$ROOT" rev-parse --verify --quiet refs/remotes/origin/main >/dev/null; then
    git -c safe.directory="*" -C "$ROOT" branch main origin/main
  else
    git -c safe.directory="*" -C "$ROOT" branch main HEAD
  fi
fi

# Tests must not reach the network: drop the proxy and add the guard.
unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy ALL_PROXY all_proxy
export PYTHONPATH="src:scripts/ci/test-guard"
export PYTHONDONTWRITEBYTECODE=1
export TMPDIR="$GATE_TMP"
if [ -n "$GATE_CEILING" ]; then export GIT_CEILING_DIRECTORIES="$GATE_CEILING"; fi

# The suite refuses to run as root (the installer and worker setup) and root ignores file modes, so a
# root job runs it as an unprivileged account that owns the checkout.
if [ "$(id -u)" -eq 0 ]; then
  # FORGECOMMAND_CI_USER: the unprivileged account a root job runs the suite as (default forgecommand-ci).
  CI_USER="${FORGECOMMAND_CI_USER:-forgecommand-ci}"
  id "$CI_USER" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$CI_USER"
  chown -R "$CI_USER:$CI_USER" "$ROOT"
  chown -R "$CI_USER:$CI_USER" "$GATE_TMP"
  CI_HOME="$(getent passwd "$CI_USER" | cut -d: -f6)"
  cat >"$CI_HOME/.gate-run.sh" <<'INNER'
set -u
cd "$1"; shift
exec "$@"
INNER
  chown "$CI_USER:$CI_USER" "$CI_HOME/.gate-run.sh"
  run_suite() {
    setpriv --reuid="$CI_USER" --regid="$CI_USER" --init-groups \
      env PATH="$PATH" HOME="$CI_HOME" USER="$CI_USER" LOGNAME="$CI_USER" TMPDIR="$TMPDIR" PYTHONPATH="$PYTHONPATH" PYTHONDONTWRITEBYTECODE=1 \
      bash "$CI_HOME/.gate-run.sh" "$ROOT" "$@"
  }
else
  run_suite() { "$@"; }
fi

LOG="$ROOT/gate.log"
set +e
# --require-joint: the PX-11 joint modules run against this commit as both trees and may not skip (tests/px11_joint.py).
# --module-home: the account's own home is on the container's filesystem, so each module gets a home under TMPDIR.
# shellcheck disable=SC2086
run_suite python3 scripts/run_tests_parallel.py --require-joint --require-tools --module-home ${CI_GATE_ARGS:-} 2>&1 | tee "$LOG"
status=${PIPESTATUS[0]}
set -e
exit "$status"
