#!/usr/bin/env bash
# Install ForgeCommand for your user and start its setup wizard.
#
#   ./install.sh [--bundle DIR (--expected-sha256 HEX | --no-expected-sha256)] [-- WIZARD-OPTIONS...]
#   ./install.sh --worker [--bundle DIR (--expected-sha256 HEX | --no-expected-sha256)]
#   ./install.sh --kubernetes [--bundle DIR (--expected-sha256 HEX | --no-expected-sha256)]
#
# Without --bundle the script installs from the source tree it sits in (the network is used by pip only). The dependencies are always
# checked against the hashes in deploy/wheelhouse/runtime.lock, and so is the build backend (setuptools) that builds ForgeCommand itself,
# which is installed first from deploy/wheelhouse/build.lock and used with no build isolation (pip never fetches a backend unchecked): on Linux x86_64 with Python 3.12 pip checks them directly; on any other
# machine scripts/build_offline_bundle.py first fetches and builds them into a private folder, which is checked against
# deploy/wheelhouse/MANIFEST.sha256 and installed offline. If that fails nothing is installed unchecked (install from a release bundle instead).
# With --bundle "<path-to-bundle>" --expected-sha256 "<digest>" it installs a release bundle completely offline, after verifying it. A bundle whose RELEASE names the Pythons it
# serves (python_tags) is refused, before anything is created, on a machine whose Python is not one of them.
#
# The script needs Python 3.12 or newer with the venv module. If they are missing it prints the commands
# that install them and stops before it writes anything. It never runs sudo.
#
# It creates one Python environment under ${XDG_DATA_HOME:-~/.local/share}/forgecommand/<release>/venv and then
# runs `forgecommand setup wizard` from it. The wizard writes the configuration, the `forgecommand`
# command in ~/.local/bin and the user service, each after your yes. This script never deletes an install (it removes only its own temporary copy of the bundle's wheels).
#
# With --worker the same package is installed for a worker machine instead, into its own folder
# ${XDG_DATA_HOME:-~/.local/share}/forgecommand-worker/<release>/venv, and `forgecommand-worker setup` runs from it. That folder is
# separate from the controller's: a machine that also has the controller installed keeps its controller files exactly as they are, and
# this script writes no controller configuration, no service, no database and nothing in ~/.local/bin. Run the same command again to
# continue a worker setup that stopped.
#
# With --kubernetes the package is installed into its own folder ${XDG_DATA_HOME:-~/.local/share}/forgecommand-kubernetes/<release>/venv (no
# service, no database, nothing in ~/.local/bin) and `forgecommand setup kubernetes` runs from it, to install ForgeCommand into a Kubernetes
# cluster with your own kubectl and helm. A bundle that carries the controller image and chart (built with --container-bundle) has both copied
# to a private folder ${XDG_STATE_HOME:-~/.local/state}/forgecommand-kubernetes/<release> (0700, the files 0600). The copies are checked
# again against the bundle's SHA256SUMS, and the image's own recorded digest against the digest in RELEASE, before the setup starts; the
# setup then loads that exact archive into a local kind cluster. Nothing is pushed anywhere and no registry is signed in to. Without --bundle
# the chart of this source folder is used and the setup asks which image to use. Run the same command again to continue a setup that stopped.
#
# Options:
#   --bundle DIR            install from a release bundle (RELEASE, SHA256SUMS and wheelhouse/) offline; DIR is the path to the bundle
#   --expected-sha256 HEX   SHA-256 of the bundle's SHA256SUMS, printed when the bundle was built; a bundle without it is refused
#   --no-expected-sha256    skips the digest check, so the install trusts the bundle's own SHA256SUMS (internal consistency, not who built it)
#   --worker                install for a worker machine (its own folder) and start `forgecommand-worker setup`; not combined with `--`
#   --kubernetes            install for a Kubernetes cluster (its own folder) and start `forgecommand setup kubernetes`; not combined with
#                           `--worker` or `--`
#   -h, --help              show this help
#   --                      everything after it is passed to `forgecommand setup wizard`
#
# Guides: docs/guides/install.md (this script) and docs/guides/setup-wizard.md (the wizard).
set -euo pipefail

say()  { printf '%s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }

BUNDLE=""
EXPECTED_SUMS=""
NO_EXPECTED_SUMS=0
WIZARD_ARGS=()
WORKER=0
KUBERNETES=0
DASHDASH=0
while [[ $# -gt 0 ]]; do
    case $1 in
        --bundle) [[ $# -ge 2 ]] || die "--bundle needs a directory."; BUNDLE=$2; shift ;;
        --expected-sha256) [[ $# -ge 2 ]] || die "--expected-sha256 needs a digest."; EXPECTED_SUMS=$2; shift ;;
        --no-expected-sha256) NO_EXPECTED_SUMS=1 ;;
        --worker) WORKER=1 ;;
        --kubernetes) KUBERNETES=1 ;;
        -h|--help) usage; exit 0 ;;
        --) DASHDASH=1; shift; WIZARD_ARGS=("$@"); break ;;
        *) die "Unknown option: $1 (see --help)." ;;
    esac
    shift
done
[[ -z $EXPECTED_SUMS || -n $BUNDLE ]] || die "--expected-sha256 only applies with --bundle."
[[ $NO_EXPECTED_SUMS -eq 0 || -n $BUNDLE ]] || die "--no-expected-sha256 only applies with --bundle."
[[ -z $EXPECTED_SUMS || $NO_EXPECTED_SUMS -eq 0 ]] || die "--expected-sha256 and --no-expected-sha256 cannot be used together. Give the digest to check the bundle against, or --no-expected-sha256 to skip that check. Nothing was changed."
[[ $WORKER -eq 0 || $DASHDASH -eq 0 ]] || die "--worker cannot be combined with '--' wizard options: the wizard is the controller's setup, and --worker starts the worker's setup instead. Nothing was changed."
[[ $KUBERNETES -eq 0 || $WORKER -eq 0 ]] || die "--kubernetes and --worker cannot be combined: one installs ForgeCommand into a cluster, the other sets up a worker machine. Run the installer once for each. Nothing was changed."
[[ $KUBERNETES -eq 0 || $DASHDASH -eq 0 ]] || die "--kubernetes cannot be combined with '--' wizard options: the setup wizard is the single-machine setup, and --kubernetes starts the Kubernetes setup instead. Nothing was changed."

# What is installed: the controller by default, a worker machine with --worker, the Kubernetes setup with --kubernetes (each in its own folder).
PRODUCT_DIR=forgecommand
PRODUCT_CMD=forgecommand
if [[ $WORKER -eq 1 ]]; then PRODUCT_DIR=forgecommand-worker; PRODUCT_CMD=forgecommand-worker; fi
if [[ $KUBERNETES -eq 1 ]]; then PRODUCT_DIR=forgecommand-kubernetes; fi

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)

say "ForgeCommand installer"
say "  Guides:  docs/guides/install.md (this installer)"
say "           docs/guides/setup-wizard.md (the setup wizard that runs next)"
say ""

[[ ${EUID:-$(id -u)} -ne 0 ]] || die "Do not run this as root. ForgeCommand installs for your own user; run it as the account that will use it."
[[ -n ${HOME:-} && -d $HOME ]] || die "HOME is not set to an existing directory."
DATA_HOME=${XDG_DATA_HOME:-$HOME/.local/share}
[[ $DATA_HOME == /* ]] || die "XDG_DATA_HOME must be an absolute path (it is '$DATA_HOME')."
STATE_HOME=${XDG_STATE_HOME:-$HOME/.local/state}
[[ $STATE_HOME == /* ]] || STATE_HOME=$HOME/.local/state

# A stop (Ctrl-C, or TERM from another program) is said in one line and deletes nothing: the next run carries on from where this one stopped.
resume_record() { [[ -f $STATE_HOME/forgecommand-setup/wizard.json && ! -L $STATE_HOME/forgecommand-setup/wizard.json ]]; }
start_over_command() {  # the command that starts the setup over, by its full path; nothing when no forgecommand command exists yet
    local program
    for program in "${VENV:+$VENV/bin/forgecommand}" "$HOME/.local/bin/forgecommand"; do
        if [[ -n $program && -f $program && -x $program ]]; then printf '%s setup wizard --start-over' "$program"; return 0; fi
    done
    return 1
}
on_stop() {  # on_stop REASON -> one line, then exit 130; the EXIT trap still removes this run's private copy, and INSTALLING=0 keeps its two lines out
    local line="Stopped: $1. Nothing was deleted. Run ./install.sh again to carry on from where it stopped." command
    trap '' INT TERM
    if resume_record && command=$(start_over_command); then line+=" To start over instead, run: $command"; fi
    INSTALLING=0
    [[ ! -t 2 ]] || printf '\n' >&2
    printf '%s\n' "$line" >&2
    exit 130
}
trap 'on_stop "you pressed Ctrl-C"' INT
trap 'on_stop "the installer was told to stop"' TERM

# ---------------------------------------------------------------- 1. Python (read only)
PY=""
PY_FOUND=()      # every Python that passed python_ok, in order (a bundle may serve a later one than the first)
python_ok() {  # python_ok CMD -> 0 when CMD is Python 3.12 or newer with the venv module and pip bootstrap
    command -v "$1" >/dev/null 2>&1 &&
        "$1" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' >/dev/null 2>&1 &&
        "$1" -c 'import venv, ensurepip' >/dev/null 2>&1
}
PY_CANDIDATES=(python3 python3.14 python3.13 python3.12)
for candidate in "${PY_CANDIDATES[@]}"; do
    if python_ok "$candidate"; then
        PY_FOUND+=("$(command -v "$candidate")")
        # A source install uses the first one; only a bundle can need a later one, so only then is the search carried on.
        [[ -n $BUNDLE ]] || break
    fi
done
if [[ ${#PY_FOUND[@]} -eq 0 ]]; then
    {
        printf 'ERROR: ForgeCommand needs Python 3.12 or newer with the venv module, and this machine does not have it.\n'
        printf 'Nothing was changed. Install it with the command for your system, then run this installer again:\n\n'
        printf '  Debian 13 or later, Ubuntu 24.04 or later:\n    sudo apt install python3 python3-venv\n\n'
        printf '  Fedora 40 or later:\n    sudo dnf install python3\n\n'
        printf 'On an older release, install Python 3.12 or newer from your distribution'"'"'s newer package source first.\n'
    } >&2
    exit 1
fi
PY=${PY_FOUND[0]}

# ---------------------------------------------------------------- 1b. the other programs ForgeCommand needs (read only)
# All of them are looked for now and named together, so nothing surfaces one at a time later in the wizard. Git matters here too: a source folder that is a Git
# checkout is named after its commit, and without Git it would get another name, so installing Git afterwards would make a second full install.
MISSING=()
command -v git >/dev/null 2>&1 || MISSING+=("Git (Debian or Ubuntu: sudo apt install git; Fedora: sudo dnf install git)")
if [[ $KUBERNETES -eq 0 && $WORKER -eq 0 ]]; then
    command -v bwrap >/dev/null 2>&1 || MISSING+=("bubblewrap, the check sandbox (Debian or Ubuntu: sudo apt install bubblewrap util-linux; Fedora: sudo dnf install bubblewrap util-linux)")
    [[ -x /usr/bin/python3 ]] || MISSING+=("the system Python at /usr/bin/python3, which the worker sandbox runs (Debian or Ubuntu: sudo apt install python3; Fedora: sudo dnf install python3)")
fi
if [[ ${#MISSING[@]} -gt 0 ]]; then
    if [[ -z $BUNDLE && -e $SCRIPT_DIR/.git ]] && ! command -v git >/dev/null 2>&1; then
        {
            printf 'ERROR: This ForgeCommand folder is a Git checkout and Git is not installed, so the install would be named differently once you install Git, and you would get a second full copy.\n'
            printf 'Nothing was changed. Install everything this machine is missing, then run this installer again:\n'
            for item in "${MISSING[@]}"; do printf '  - %s\n' "$item"; done
        } >&2
        exit 1
    fi
    warn "This machine is missing programs the setup will need. You can install them now, before the setup asks (the installer goes on meanwhile):"
    for item in "${MISSING[@]}"; do warn "  - $item"; done
fi

# ---------------------------------------------------------------- 2. the release (read only)
# The release and bundle checks are one stdlib-only Python program, run once with the Python found above: it verifies the bundle (or
# identifies the source tree), chooses the bundle's Python, and decides whether the release folder is free or provably the same install.
# It writes nothing. Its standard output is key=value lines, read here one by one and never evaluated or sourced.
CHECKER=$SCRIPT_DIR/scripts/install_check.py
[[ -f $CHECKER && ! -L $CHECKER ]] ||
    die "scripts/install_check.py is missing next to this installer. Run install.sh from the whole ForgeCommand folder it came in. Nothing was changed."

if [[ -n $BUNDLE ]]; then
    [[ -d $BUNDLE ]] || die "$BUNDLE is not a directory."
    BUNDLE=$(cd "$BUNDLE" && pwd -P)
fi

CHECK_ARGS=(--source-dir "$SCRIPT_DIR" --data-dir "$DATA_HOME" --product-dir "$PRODUCT_DIR" --product-cmd "$PRODUCT_CMD")
for candidate in "${PY_FOUND[@]}"; do CHECK_ARGS+=(--python "$candidate"); done
if [[ -n $BUNDLE ]]; then CHECK_ARGS+=(--bundle "$BUNDLE"); fi
if [[ -n $EXPECTED_SUMS ]]; then CHECK_ARGS+=(--expected-sha256 "$EXPECTED_SUMS"); fi
if [[ $NO_EXPECTED_SUMS -eq 1 ]]; then CHECK_ARGS+=(--no-expected-sha256); fi

ACTION=""
RELEASE_ID=""
RELEASE_DIR=""
WHEEL_REL=""
IMAGE_ARCHIVE=""  # set only for a bundle that carries the image and chart; verified by the checker, not copied to the stage (FC-41.4)
IMAGE_DIGEST=""
IMAGE_REFERENCE=""
CHART_REL=""
MARKER=""
CHECK_STATUS=""
while IFS= read -r line; do
    case $line in
        info=*) say "${line#info=}" ;;
        warn=*) warn "${line#warn=}" ;;
        action=*) ACTION=${line#action=} ;;
        release_id=*) RELEASE_ID=${line#release_id=} ;;
        release_dir=*) RELEASE_DIR=${line#release_dir=} ;;
        python=*) PY=${line#python=} ;;
        wheel=*) WHEEL_REL=${line#wheel=} ;;
        image_archive=*) IMAGE_ARCHIVE=${line#image_archive=} ;;
        image_digest=*) IMAGE_DIGEST=${line#image_digest=} ;;
        image_reference=*) IMAGE_REFERENCE=${line#image_reference=} ;;
        chart=*) CHART_REL=${line#chart=} ;;
        marker=*) MARKER+=${MARKER:+$'\n'}${line#marker=} ;;
        checker_status=*) CHECK_STATUS=${line#checker_status=} ;;
        *) die "scripts/install_check.py gave an answer this installer does not understand. Nothing was changed." ;;
    esac
done < <(checker_status=0; "$PY" -I "$CHECKER" "${CHECK_ARGS[@]}" || checker_status=$?; printf 'checker_status=%s\n' "$checker_status")
# On a refusal the checker has already printed its ERROR text; nothing has been written.
[[ $CHECK_STATUS == 0 ]] || exit 1
[[ ( $ACTION == create || $ACTION == reuse || $ACTION == resume ) && -n $RELEASE_ID && -n $RELEASE_DIR && -n $MARKER && ( -z $BUNDLE || -n $WHEEL_REL ) ]] ||
    die "scripts/install_check.py gave no install decision (it was run with $PY). Nothing was changed."

# --kubernetes installs the image and chart a bundle carries; a bundle without them cannot serve it.
if [[ $KUBERNETES -eq 1 && -n $BUNDLE && ( -z $IMAGE_ARCHIVE || -z $CHART_REL ) ]]; then
    die "This bundle carries no controller image and chart, so --kubernetes has nothing to install from it. Use a bundle built with the container option (scripts/build_install_bundle.py --container-bundle DIR), or run ./install.sh --kubernetes without --bundle to use this folder's chart and name an image yourself. Nothing was changed."
fi

# What the checker said is read as untrusted text: the release folder must be exactly <data folder>/<product folder>/<release id> with a
# plain release id (no slash, no ".."), and the Python must be one this script itself found and tested above.
PRODUCT_ROOT="$DATA_HOME/$PRODUCT_DIR"
if [[ ! $RELEASE_ID =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ || $RELEASE_ID == *..* || $RELEASE_DIR != "$PRODUCT_ROOT/$RELEASE_ID" ]]; then
    die "scripts/install_check.py named a release folder outside $PRODUCT_ROOT, so this installer will not use it. Run install.sh from an unmodified copy of the ForgeCommand folder it came in. Nothing was changed."
fi
python_is_known=0
for candidate in "${PY_FOUND[@]}"; do [[ $PY == "$candidate" ]] && python_is_known=1; done
[[ $python_is_known -eq 1 ]] ||
    die "scripts/install_check.py chose a Python this installer did not find on this machine, so it will not use it. Run install.sh from an unmodified copy of the ForgeCommand folder it came in. Nothing was changed."

# ---------------------------------------------------------------- 3. the environment
VENV="$RELEASE_DIR/venv"
INSTALLING=0
STAGE=""
remove_stage() {  # remove this run's private copy of the bundle's wheels (only a folder this script made with mktemp, under its own product folder)
    if [[ -n $STAGE && $STAGE == "$PRODUCT_ROOT"/.staging.* && -d $STAGE && ! -L $STAGE ]]; then rm -rf -- "$STAGE"; fi
    STAGE=""
}
BUILD_COPY=""
make_build_copy() {  # copy the source into this run's private folder, without build/, dist/, .git or any *.egg-info, and build from the copy: a stale build/lib of an earlier build is never packaged, and the source folder is not written to
    if [[ -z $STAGE ]]; then
        STAGE=$(mktemp -d "$PRODUCT_ROOT/.staging.XXXXXX") || die "Could not make a private working folder under $PRODUCT_ROOT. Check that the folder is yours and has free space, then run the installer again."
    fi
    BUILD_COPY="$STAGE/source"
    "$VENV/bin/python" -I -c '
import shutil, sys
source, target = sys.argv[1:3]
def skip(directory, names):
    left_out = {name for name in names if name.endswith(".egg-info") or name == "__pycache__"}
    if directory == source:
        left_out |= {"build", "dist", ".git"} & set(names)
    return left_out
shutil.copytree(source, target, ignore=skip, symlinks=True)
' "$SCRIPT_DIR" "$BUILD_COPY" ||
        die "A clean copy of the source to build from could not be made under $PRODUCT_ROOT (see above). Check that the folder is yours and has free space, then run the installer again. Nothing was installed."
}
K_TMP=()   # this run's unfinished copies in the Kubernetes folder (removed on a refusal)
on_exit() {
    local status=$?
    remove_stage
    if [[ ${#K_TMP[@]} -gt 0 ]]; then rm -f -- "${K_TMP[@]}"; fi
    if [[ $status -ne 0 && $INSTALLING -eq 1 ]]; then
        warn "The install stopped before it finished. $RELEASE_DIR was left as it is; this script never deletes an install."
        warn "Fix the cause shown above, then run the installer again: it carries on from where it stopped, and you do not need to move anything."
    fi
}
trap on_exit EXIT

stage_bundle() {  # stage_bundle -> copies the bundle's files into $STAGE and proves the copies are the bytes the checker verified
    local sums_expected="" wheel_expected="" mark path
    while IFS= read -r mark; do
        case $mark in
            sums_sha256=*) sums_expected=${mark#sums_sha256=} ;;
            wheel_sha256=*) wheel_expected=${mark#wheel_sha256=} ;;
        esac
    done <<<"$MARKER"
    [[ $sums_expected =~ ^[0-9a-f]{64}$ && $wheel_expected =~ ^[0-9a-f]{64}$ ]] ||
        die "scripts/install_check.py did not name the bundle's checksums. Nothing was installed."
    STAGE=$(mktemp -d "$PRODUCT_ROOT/.staging.XXXXXX") || die "Could not make a private working folder under $PRODUCT_ROOT. Check that the folder is yours and has free space, then run the installer again."
    chmod 700 -- "$STAGE"
    mkdir -- "$STAGE/wheelhouse"
    if [[ ! -f $BUNDLE/SHA256SUMS || -L $BUNDLE/SHA256SUMS ]] || ! cp -- "$BUNDLE/SHA256SUMS" "$STAGE/SHA256SUMS"; then
        die "The bundle's SHA256SUMS cannot be copied as a plain file. Do not install it; rebuild or re-transfer the bundle. Nothing was installed."
    fi
    [[ $(sha256sum -- "$STAGE/SHA256SUMS") == "$sums_expected  $STAGE/SHA256SUMS" ]] ||
        die "The bundle's SHA256SUMS changed after it was checked. Do not install it; rebuild or re-transfer the bundle. Nothing was installed."
    local copied=0 checklist=""
    while IFS= read -r line || [[ -n $line ]]; do
        [[ $line =~ ^[0-9a-f]{64}\ \ (RELEASE|wheelhouse/[A-Za-z0-9._+-]+\.whl|images/[A-Za-z0-9._+-]+\.tar|charts/[A-Za-z0-9._+-]+\.tgz)$ ]] ||
            die "The bundle's SHA256SUMS has a line this installer does not understand. Do not install it; rebuild or re-transfer the bundle. Nothing was installed."
        path=${BASH_REMATCH[1]}
        copied=1
        # The image archive and chart were verified in place by the checker; a normal install does not use them, so they are not copied.
        [[ $path == images/* || $path == charts/* ]] && continue
        checklist+=$line$'\n'
        if [[ ! -f $BUNDLE/$path || -L $BUNDLE/$path ]] || ! cp -- "$BUNDLE/$path" "$STAGE/$path"; then
            die "A bundle file cannot be copied as a plain file: $path. Do not install it; rebuild or re-transfer the bundle. Nothing was installed."
        fi
    done <"$STAGE/SHA256SUMS"
    [[ $copied -eq 1 ]] || die "The bundle lists no files. Do not install it; rebuild or re-transfer the bundle. Nothing was installed."
    (cd "$STAGE" && printf '%s' "$checklist" | sha256sum --check --strict --quiet >/dev/null 2>&1) ||
        die "A bundle file changed after it was checked, so it does not match its recorded checksum. Do not install it; rebuild or re-transfer the bundle. Nothing was installed."
    [[ $(sha256sum -- "$STAGE/$WHEEL_REL") == "$wheel_expected  $STAGE/$WHEEL_REL" ]] ||
        die "The ForgeCommand wheel changed after it was checked. Do not install it; rebuild or re-transfer the bundle. Nothing was installed."
}

STAGED_IMAGE=""
STAGED_CHART=""
IMAGE_REPO=""
stage_container() {  # stage_container -> copies the bundle's image archive and chart to a private folder and proves the copies are the bytes the checker verified
    local sums_expected="" mark line path want copy kdir ktmp sums_copy image_copy chart_copy digest_line
    while IFS= read -r mark; do
        case $mark in sums_sha256=*) sums_expected=${mark#sums_sha256=} ;; esac
    done <<<"$MARKER"
    [[ $sums_expected =~ ^[0-9a-f]{64}$ ]] || die "scripts/install_check.py did not name the bundle's checksums. Nothing was installed."
    [[ $IMAGE_ARCHIVE =~ ^images/[A-Za-z0-9._+-]+\.tar$ && $CHART_REL =~ ^charts/[A-Za-z0-9._+-]+\.tgz$ && $IMAGE_DIGEST =~ ^sha256:[0-9a-f]{64}$ ]] ||
        die "scripts/install_check.py named an image or chart this installer does not understand. Run install.sh from an unmodified copy of the ForgeCommand folder it came in. Nothing was changed."
    # The repository name the setup pins: the bundle's image reference without its tag (a tag can be moved; the digest is what is pinned).
    IMAGE_REPO=${IMAGE_REFERENCE%%@*}
    [[ ${IMAGE_REPO##*/} != *:* ]] || IMAGE_REPO=${IMAGE_REPO%:*}
    [[ $IMAGE_REPO =~ ^[a-z0-9][a-z0-9._/-]*$ ]] ||
        die "The bundle's image reference is not a plain lower-case repository name once its tag is removed, so the setup cannot pin it. Rebuild the bundle with an image named like forgecommand:1.0. Nothing was installed."
    ktmp=$STATE_HOME/forgecommand-kubernetes
    kdir=$ktmp/$RELEASE_ID
    mkdir -p -- "$ktmp" || die "Could not make $ktmp. Check that the folder is yours and has free space, then run the installer again."
    [[ -d $ktmp && ! -L $ktmp && -O $ktmp ]] || die "$ktmp is not a plain folder owned by you, so this installer will not use it. Nothing was changed."
    chmod 700 -- "$ktmp"
    [[ -d $kdir || -L $kdir ]] || mkdir -- "$kdir" || die "Could not make $kdir. Check that the folder is yours and has free space, then run the installer again."
    [[ -d $kdir && ! -L $kdir && -O $kdir ]] || die "$kdir is not a plain folder owned by you, so this installer will not use it. Nothing was changed."
    chmod 700 -- "$kdir"

    # The bundle's SHA256SUMS, copied and proved to be the file the checker verified; the copies are checked against the lines it holds.
    sums_copy=$(mktemp "$kdir/.sums.XXXXXX") || die "Could not make a private file under $kdir. Check that the folder is yours and has free space, then run the installer again."
    K_TMP+=("$sums_copy")
    if [[ ! -f $BUNDLE/SHA256SUMS || -L $BUNDLE/SHA256SUMS ]] || ! cp -- "$BUNDLE/SHA256SUMS" "$sums_copy"; then
        die "The bundle's SHA256SUMS cannot be copied as a plain file. Do not install it; rebuild or re-transfer the bundle. Nothing was installed."
    fi
    [[ $(sha256sum -- "$sums_copy") == "$sums_expected  $sums_copy" ]] ||
        die "The bundle's SHA256SUMS changed after it was checked. Do not install it; rebuild or re-transfer the bundle. Nothing was installed."
    image_copy=$(mktemp "$kdir/.image.XXXXXX") && chart_copy=$(mktemp "$kdir/.chart.XXXXXX") ||
        die "Could not make a private file under $kdir. Check that the folder is yours and has free space, then run the installer again."
    K_TMP+=("$image_copy" "$chart_copy")
    for path in "$IMAGE_ARCHIVE" "$CHART_REL"; do
        want=""
        while IFS= read -r line || [[ -n $line ]]; do
            if [[ $line =~ ^([0-9a-f]{64})\ \ (.+)$ && ${BASH_REMATCH[2]} == "$path" ]]; then want=${BASH_REMATCH[1]}; fi
        done <"$sums_copy"
        [[ -n $want ]] || die "The bundle's SHA256SUMS does not list $path. Do not install it; rebuild or re-transfer the bundle. Nothing was installed."
        copy=$image_copy
        if [[ $path == charts/* ]]; then copy=$chart_copy; fi
        if [[ ! -f $BUNDLE/$path || -L $BUNDLE/$path ]] || ! cp -- "$BUNDLE/$path" "$copy"; then
            die "A bundle file cannot be copied as a plain file: $path. Do not install it; rebuild or re-transfer the bundle. Nothing was installed."
        fi
        chmod 600 -- "$copy"
        [[ $(sha256sum -- "$copy") == "$want  $copy" ]] ||
            die "$path changed after it was checked, so the copy does not match its recorded checksum. Do not install it; rebuild or re-transfer the bundle. Nothing was installed."
    done
    # The archive's own record of its image is read again from the copy, by the checker (not re-implemented here).
    digest_line=$("$PY" -I "$CHECKER" --image-index-digest "$image_copy") ||
        die "The image copy could not be verified (see above). Do not install it; rebuild or re-transfer the bundle. Nothing was installed."
    [[ $digest_line == "image_digest=$IMAGE_DIGEST" ]] ||
        die "The image copy does not record the image digest named in RELEASE. Do not install it; rebuild or re-transfer the bundle. Nothing was installed."
    STAGED_IMAGE=$kdir/${IMAGE_ARCHIVE#images/}
    STAGED_CHART=$kdir/${CHART_REL#charts/}
    mv -f -- "$image_copy" "$STAGED_IMAGE" && mv -f -- "$chart_copy" "$STAGED_CHART" ||
        die "The verified copies could not be moved into $kdir. Check that the folder is yours and has free space, then run the installer again."
    rm -f -- "$sums_copy"
    K_TMP=()
}

if [[ $KUBERNETES -eq 1 && -n $BUNDLE ]]; then
    say "== Copy the bundle's image and chart to a private folder and check the copies"
    stage_container
    say "   Image: $STAGED_IMAGE"
    say "   Chart: $STAGED_CHART"
fi

REUSE=0
if [[ $ACTION == reuse ]]; then
    REUSE=1
    say "== The environment for $RELEASE_ID already exists at $VENV."
    say "   Reusing it: its install record matches this exact release byte for byte, so nothing needs installing again."
fi

if [[ $REUSE -eq 0 ]]; then
    say "== Create the environment $VENV"
    # One install at a time per product: the lock is held on the product folder until the install is recorded.
    command -v flock >/dev/null 2>&1 || die "This installer needs the flock program (part of util-linux), and this machine does not have it. Install util-linux with your system's package manager, then run this installer again. Nothing was changed."
    mkdir -p -- "$PRODUCT_ROOT"
    exec {LOCK_FD}<"$PRODUCT_ROOT"
    flock -n "$LOCK_FD" ||
        die "Another ForgeCommand install is already running for $PRODUCT_ROOT. Wait for it to finish, then run this installer again. Nothing was changed."
    if [[ -n $BUNDLE ]]; then
        say "== Copy the bundle's files to a private folder and check the copies"
        stage_bundle
    fi
    NOTE=$PRODUCT_ROOT/.installing-$RELEASE_ID   # noted beside the release folder while it is being made, so a stopped install is told from someone else's folder
    if [[ $ACTION == resume ]]; then
        # The checker proved this folder is an unfinished install of this same source that holds nothing but its environment: carry on in it.
        [[ -d $RELEASE_DIR && ! -L $RELEASE_DIR && -O $RELEASE_DIR ]] ||
            die "$RELEASE_DIR is not a plain folder owned by you, so this installer will not use it. It was left as it is."
        say "   An earlier run of this installer stopped here before it finished; carrying on from there."
        INSTALLING=1
        "$PY" -m venv --clear "$VENV"
    else
        # No -p: the release folder must be new. If it appeared since the check, it belongs to someone else's install and is left alone.
        mkdir -- "$RELEASE_DIR" 2>/dev/null ||
            die "$RELEASE_DIR appeared while this installer was running, so it was left alone. If another install made it, run this installer again: it reuses an install it can prove is the same. Nothing was changed by this installer."
        [[ -d $RELEASE_DIR && ! -L $RELEASE_DIR && -O $RELEASE_DIR ]] ||
            die "$RELEASE_DIR is not a plain folder owned by you, so this installer will not use it. It was left as it is."
        printf '%s\n' "$MARKER" >"$NOTE" || die "The note that this install has begun could not be written beside $RELEASE_DIR. Check that the folder is yours and has free space, then run the installer again."
        INSTALLING=1
        "$PY" -m venv "$VENV"
    fi
    PIP=("$VENV/bin/python" -m pip --disable-pip-version-check install --quiet)
    if [[ -n $BUNDLE ]]; then
        say "== Install $WHEEL_REL offline"
        "${PIP[@]}" --compile --no-cache-dir --no-index --find-links "$STAGE/wheelhouse" "$STAGE/$WHEEL_REL"
    else
        LOCK="$SCRIPT_DIR/deploy/wheelhouse/runtime.lock"
        BUILD_LOCK="$SCRIPT_DIR/deploy/wheelhouse/build.lock"
        if [[ ! -f $LOCK || ! -f $BUILD_LOCK ]]; then
            die "The dependencies and the build backend must be checked against the hashes in deploy/wheelhouse/runtime.lock and deploy/wheelhouse/build.lock, and this source folder does not have both. Because they could not be checked against their hashes, nothing was installed from the network unchecked. Use a complete copy of the ForgeCommand source, or install from a release bundle with ./install.sh --bundle \"<path-to-bundle>\" --expected-sha256 \"<digest>\" (offline, hash-checked)."
        fi
        if [[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] &&
            "$VENV/bin/python" -c 'import sys; sys.exit(0 if sys.version_info[:2] == (3, 12) else 1)'; then
            say "== Install the dependencies, checked against deploy/wheelhouse/runtime.lock (the network is used by pip only)"
            "${PIP[@]}" --require-hashes -r "$LOCK"
            say "== Install the build backend, checked against deploy/wheelhouse/build.lock (the network is used by pip only)"
            "${PIP[@]}" --require-hashes -r "$BUILD_LOCK"
            say "== Install ForgeCommand from a clean copy of $SCRIPT_DIR (no build isolation: the checked build backend is used)"
            make_build_copy
            "${PIP[@]}" --no-deps --no-build-isolation "$BUILD_COPY"
            remove_stage
        else
            # Any other machine: the same hash-locked wheels are fetched and built by the repository's own builder into a private folder,
            # checked against deploy/wheelhouse/MANIFEST.sha256, and installed offline. There is no unchecked fallback.
            BUILDER="$SCRIPT_DIR/scripts/build_offline_bundle.py"
            if [[ ! -f $BUILDER ]]; then
                die "The dependencies must be checked against the hashes in the deploy/wheelhouse locks, which needs scripts/build_offline_bundle.py, and this source folder does not have it. Because the dependencies could not be checked against their hashes, nothing was installed from the network unchecked. Use a complete copy of the ForgeCommand source, or install from a release bundle with ./install.sh --bundle \"<path-to-bundle>\" --expected-sha256 \"<digest>\" (offline, hash-checked)."
            fi
            say "== Fetch the dependencies named in deploy/wheelhouse/runtime.lock and check them against their hashes (the network is used by pip only)"
            STAGE=$(mktemp -d "$PRODUCT_ROOT/.staging.XXXXXX") || die "Could not make a private working folder under $PRODUCT_ROOT. Check that the folder is yours and has free space, then run the installer again."
            "$VENV/bin/python" -I "$BUILDER" wheels "$STAGE/wheelhouse" ||
                die "The dependencies could not be fetched and checked against their hashes (see above), so nothing was installed from the network unchecked. The message above says whether a download failed or a built file did not match its recorded hash. For a download that failed, check that pip on this machine can reach its package index (the installer follows your pip settings), then run the installer again, or install from a release bundle with ./install.sh --bundle \"<path-to-bundle>\" --expected-sha256 \"<digest>\" (offline, hash-checked)."
            say "== Install the checked dependencies offline"
            "${PIP[@]}" --no-index --find-links "$STAGE/wheelhouse" --require-hashes -r "$LOCK"
            say "== Install the build backend offline, checked against deploy/wheelhouse/build.lock"
            "${PIP[@]}" --no-index --find-links "$STAGE/wheelhouse" --require-hashes -r "$BUILD_LOCK"
            say "== Install ForgeCommand from a clean copy of $SCRIPT_DIR (no network, no build isolation: the checked build backend is used)"
            make_build_copy
            "${PIP[@]}" --no-deps --no-index --no-build-isolation "$BUILD_COPY"
            remove_stage
        fi
    fi
    say "== Remove the install tools from the environment (pip and the build backend are not needed to run ForgeCommand)"
    # Isolated mode (-I) so nothing from the caller's PYTHONPATH or the current folder can stand in for either tool. setuptools goes first
    # (a source install puts it there from build.lock), and pip goes last because it is needed to remove the other one.
    if "$VENV/bin/python" -I -c 'import setuptools' >/dev/null 2>&1; then
        "$VENV/bin/python" -I -m pip --disable-pip-version-check uninstall -y setuptools >/dev/null ||
            die "The build backend (setuptools) could not be removed from $VENV, so the install was not finished. Run this installer again."
    fi
    "$VENV/bin/python" -I -m pip --disable-pip-version-check uninstall -y pip >/dev/null ||
        die "pip could not be removed from $VENV, so the install was not finished. Run this installer again."
    if "$VENV/bin/python" -I -c 'import pip' >/dev/null 2>&1; then
        die "pip is still importable in $VENV after it was removed, so the install was not finished. Run this installer again."
    fi
    [[ -x $VENV/bin/$PRODUCT_CMD ]] || die "The install finished but $VENV/bin/$PRODUCT_CMD does not exist."
    say "== Record what the installer wrote (so a later reset removes only that)"
    "$VENV/bin/python" -I -m compileall -q "$VENV" >/dev/null || warn "Some files could not be compiled ahead of time; that is harmless."
    "$VENV/bin/python" -I -m forgecommand.release_manifest write "$RELEASE_DIR" >/dev/null ||
        die "The install finished but its file record could not be written under $RELEASE_DIR."
    printf '%s\n' "$MARKER" >"$RELEASE_DIR/INSTALLED"
    rm -f -- "$NOTE"
    INSTALLING=0
    remove_stage
    exec {LOCK_FD}<&-   # release the lock before the wizard starts, so it does not hold it while it runs
fi

# ---------------------------------------------------------------- 4. the worker's setup (--worker)
if [[ $WORKER -eq 1 ]]; then
    say ""
    say "== Start the worker setup"
    say "   Release: $RELEASE_ID"
    say "   Command: $VENV/bin/forgecommand-worker"
    say "   This installed only the worker's own folder. If setup stops, continue by running this same command again."
    say ""
    WORKER_ROOT=${FORGECOMMAND_WORKER_ROOT:-$HOME/.local/state/forgecommand-worker}
    WORKER_ARGS=(setup)
    if [[ -f $WORKER_ROOT/setup-progress.json && ! -L $WORKER_ROOT/setup-progress.json ]]; then WORKER_ARGS+=(--resume); fi
    exec env PATH="$VENV/bin:$PATH" FORGECOMMAND_INSTALLER="$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")" "$VENV/bin/forgecommand-worker" "${WORKER_ARGS[@]}"
fi

# ---------------------------------------------------------------- 4b. the Kubernetes setup (--kubernetes)
if [[ $KUBERNETES -eq 1 ]]; then
    say ""
    say "== Start the Kubernetes setup"
    say "   Release: $RELEASE_ID"
    say "   Command: $VENV/bin/forgecommand setup kubernetes"
    say "   This installed only the Kubernetes setup's own folder. It asks before it changes your cluster. If it stops, continue by running this same command again."
    say ""
    K8S_ARGS=(setup kubernetes)
    if [[ -n $BUNDLE ]]; then
        K8S_ARGS+=(--chart "$STAGED_CHART" --image-archive "$STAGED_IMAGE" --image-digest "$IMAGE_DIGEST" --image-reference "$IMAGE_REPO")
    elif [[ -f $SCRIPT_DIR/deploy/helm/forgecommand/Chart.yaml ]]; then
        K8S_ARGS+=(--chart "$SCRIPT_DIR/deploy/helm/forgecommand")
    fi
    exec env PATH="$VENV/bin:$PATH" FORGECOMMAND_INSTALLER="$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")" "$VENV/bin/forgecommand" "${K8S_ARGS[@]}"
fi

# ---------------------------------------------------------------- 5. the wizard
say ""
say "== Start the setup wizard"
say "   Release: $RELEASE_ID"
say "   Command: $VENV/bin/forgecommand"
say "   The wizard asks before it writes anything. If it stops before it has written the forgecommand command,"
say "   continue by running this installer again: it reuses this environment and the wizard picks up where it stopped."
say "   Once the wizard has written the forgecommand command, forgecommand completion bash (also zsh and fish) prints a script that adds Tab completion to your shell."
# A wizard that stopped part-way continues by itself when this installer is run again with no wizard arguments.
if [[ ${#WIZARD_ARGS[@]} -eq 0 ]] && resume_record; then
    WIZARD_ARGS=(--resume)
    say "   An earlier setup was found, so the wizard continues where it stopped. To start over instead, run: $VENV/bin/forgecommand setup wizard --start-over (it forgets only where the wizard stopped and removes nothing installed). To remove everything the installer put in place, run: $VENV/bin/forgecommand setup reset --plan (it lists what it would remove and changes nothing until you confirm with the digest it prints)."
fi
say ""
# The wizard prints this file's full path as the command to run again, because a new login shell may not have the launcher on its PATH.
exec env PATH="$VENV/bin:$PATH" FORGECOMMAND_INSTALLER="$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")" "$VENV/bin/forgecommand" setup wizard ${WIZARD_ARGS[@]+"${WIZARD_ARGS[@]}"}
