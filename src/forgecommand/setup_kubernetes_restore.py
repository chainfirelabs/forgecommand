"""``forgecommand setup kubernetes restore``: the guided Kubernetes restore (FC-P11-04), the steps of ``docs/guides/install-kubernetes.md#restore`` run for you.

It runs on the person's own machine and drives their ``kubectl`` and ``helm`` as argument lists (never a shell string), as steps of the same wizard engine the other setup paths
use.  Every step shows exactly what it will run and needs the person's yes (an answers file needs ``true`` for the step's name); ``--resume`` checks every step again against the
cluster and continues at the first one that is not done.  The steps:

1. stop the old controller (scale its StatefulSet to 0, wait for its pod to go) before any copy;
2. create the restored state claim (never one that already exists and was not made here);
3. plan the restore in a short-lived pod and refuse unless the plan's database digest is the one the person gave (``--expected-sha256``);
4. run the restore Job, rendered from the chart's ``restore-job.yaml`` alone (``helm template``, then ``kubectl apply``): the old release is never upgraded, so the old controller
   stays at zero for the whole restore;
5. copy what a backup never holds from the old volume (``backups.KEEP_BESIDE_PATHS`` and ``config/``), never over a file the restore wrote;
6. install the restored release (restore and backup off, the old release's own settings, the old project claim); when the old release is one ``forgecommand setup kubernetes`` made,
   the restored release is made the same way (that setup's own settings shape, a new stamp) and then handed over to it: the setup state folder's ``release-stamp.json`` and ``values.yaml`` now
   name it (the previous ones are kept as ``*.before-restore``), so a rerun of ``forgecommand setup kubernetes`` manages the restored release;
7. check it: pod ready, ``status`` answers, the machine authority and the credential key are private; it starts emergency-stopped, and the command that clears that is printed;
8. a separately confirmed last step: uninstall the old release (its state claim is kept).  A no leaves it at zero replicas.

Rules it keeps: the old volume is only ever mounted read-only and is never deleted; the person's kubeconfig is never changed; unknown state fails closed with a plain message.
"""
from __future__ import annotations

import copy
import json
import os
import re
import secrets
import shlex
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence, TextIO

from .backups import KEEP_BESIDE_PATHS
from .setup_kubernetes import (
    STAMP_ANNOTATION,
    STAMP_RECORD,
    VALUES_NAME,
    Choices,
    Cluster,
    HostSession,
    _brief,
    _container_image,
    _show_argv,
    build_values,
    default_chart,
    stored_shape,
)
from .setup_kubernetes import _write_private as _write_setup_private
from .setup_wizard import (
    EXIT_NOT_COMPLETE,
    Answers,
    CommandRunner,
    FactResult,
    NeedsInteractive,
    Step,
    StepContext,
    WizardError,
    clean,
    installed_launcher,
    load_answers,
    resolve_look,
    run_wizard,
)

RESTORE_COMMAND = "forgecommand setup kubernetes restore"
RESTORE_RESUME_COMMAND = RESTORE_COMMAND + " --resume"
ACCEPT_UNVERIFIED_KEY = "accept_unverified_config"     # the restore-plan step's answer that says yes to unproven configuration and documents
STEP_NAMES = ("restore-stop-old", "restore-claim", "restore-plan", "restore-run", "restore-copy", "restore-install", "restore-health", "restore-uninstall-old")
CREATED_BY_ANNOTATION = "forgecommand.restore/created-by"
CREATED_BY = "setup-kubernetes-restore"
SOURCE_MOUNT, TARGET_MOUNT, PLAN_TARGET = "/backup", "/var/lib/forgecommand", "/var/lib/forgecommand/"
FS_GROUP = 10001
JOB_WAIT = "10m"
INSTALL_TIMEOUT = "5m"
_DNS_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
_SHA = re.compile(r"[0-9a-f]{64}")
_PATH = re.compile(r"[A-Za-z0-9._][A-Za-z0-9._/-]*")
_QUANTITY = re.compile(r"(\d+(?:\.\d+)?)(Ki|Mi|Gi|Ti|Pi|K|M|G|T|P|m)?")
_UNITS = {"": 1.0, "m": 0.001, "K": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "P": 1e15, "Ki": 1024.0, "Mi": 1024.0**2, "Gi": 1024.0**3, "Ti": 1024.0**4, "Pi": 1024.0**5}
PRIVATE_MODES_SCRIPT = 'for p in "$@"; do if [ -e "$p" ]; then stat -c "%a %n" -- "$p" || exit 1; fi; done'
PRIVATE_PATHS = (f"{TARGET_MOUNT}/.runtime/state/machine-ca", f"{TARGET_MOUNT}/.runtime/state/credential-key")


@dataclass
class RestoreChoices:
    """What the person gave, what was read from the old release, and what this run has done."""

    namespace: str
    release: str
    new_release: str
    backup_path: str
    expected_sha256: str
    chart: str
    # read from the old release before any step
    values: dict[str, Any] = field(default_factory=dict)
    image: str = ""
    pull_secrets: list[str] = field(default_factory=list)
    project_claim: str = ""
    old_size: str = ""
    storage_class: str = ""
    # decided in this run
    plan_digest: str = ""
    # the person's yes, in this run, to restoring the configuration and documents a database-only digest does not prove (renders restore.acceptUnverifiedConfig)
    accept_unverified_config: bool = False
    copied: bool = False
    uninstall_declined: bool = False
    state_root: Path = Path(".")
    # the hand-over to ``forgecommand setup kubernetes`` (None when this restore does not hand over; ``handover_note`` then says why)
    setup_root: Path = Path(".")
    context: str = ""
    handover: "HandOver | None" = None
    handover_note: str = ""


HANDOVER_RECORD = "handover.json"          # in the restore's own state folder: the stamp picked for the restored release, kept so --resume reuses it
BEFORE_RESTORE = ".before-restore"


@dataclass
class HandOver:
    """What the restored release is installed with when it is handed over to ``forgecommand setup kubernetes``: that setup's own values for it, and the stamp that marks it as its own."""

    candidate: Choices
    stamp: str

    def values(self) -> dict[str, Any]:
        return build_values(self.candidate, self.stamp)

    def values_text(self) -> str:
        return json.dumps(self.values(), indent=2) + "\n"


def fullname(release: str, values: Mapping[str, Any]) -> str:
    """The chart's own ``forgecommand.fullname`` for a release (templates/_helpers.tpl)."""
    override = values.get("fullnameOverride")
    if override:
        return str(override)[:63].rstrip("-")
    name = str(values.get("nameOverride") or "forgecommand")
    return (release if name in release else f"{release}-{name}")[:63].rstrip("-")


def state_claim(workload: str) -> str:
    return f"state-{workload}-0"


def quantity_bytes(text: str) -> float | None:
    found = _QUANTITY.fullmatch(text.strip())
    return float(found.group(1)) * _UNITS[found.group(2) or ""] if found else None


# ----------------------------------------------------------------------------- the one place each cluster fact is read


def _json_text(text: str) -> dict[str, Any] | None:
    try:
        found = json.JSONDecoder().raw_decode(text.lstrip())[0] if text.strip() else None
    except ValueError:
        return None
    return found if isinstance(found, dict) else None


def _get(cluster: Cluster, choices: RestoreChoices, kind: str, name: str) -> dict[str, Any] | None:
    """One object as JSON; None when the cluster says it does not exist.  Anything else that goes wrong is a plain stop (unknown state fails closed)."""
    code, out, err = cluster.run(cluster.kubectl("get", kind, name, "--namespace", choices.namespace, "-o", "json"))
    if code != 0:
        if "notfound" in err.lower().replace(" ", ""):
            return None
        raise WizardError(f"The cluster could not report on {kind}/{name} ({_brief(err)}). Nothing was changed by this check. Check that you can reach the cluster and may read {kind} in {choices.namespace!r}, "
                          f"then run `{RESTORE_RESUME_COMMAND}` again.")
    found = _json_text(out)
    if found is None:
        raise WizardError(f"The cluster's answer about {kind}/{name} could not be read, so nothing was assumed. Run `{RESTORE_RESUME_COMMAND}` again.")
    return found


def _helm_status(cluster: Cluster, choices: RestoreChoices, release: str) -> str:
    """Helm's own status word for a release, or ``absent``."""
    code, out, err = cluster.run(cluster.helm("status", release, "--namespace", choices.namespace, "-o", "json"))
    if code != 0:
        if "not found" in err.lower():
            return "absent"
        raise WizardError(f"Helm could not report on the release {release!r} ({_brief(err)}). Nothing was changed. Check you can reach the cluster, then run `{RESTORE_RESUME_COMMAND}` again.")
    found = _json_text(out)
    try:
        return str((found or {})["info"]["status"])
    except (KeyError, TypeError):
        raise WizardError(f"Helm's answer about {release!r} could not be read, so nothing was assumed. Run `{RESTORE_RESUME_COMMAND}` again.") from None


def _helm_values(cluster: Cluster, choices: RestoreChoices, release: str) -> dict[str, Any]:
    code, out, err = cluster.run(cluster.helm("get", "values", release, "--namespace", choices.namespace, "-o", "json"))
    if code != 0:
        raise WizardError(f"Helm could not read the settings of {release!r} ({_brief(err)}), so the restored release cannot be given the same ones. Nothing was changed.")
    try:
        found = json.loads(out) if out.strip() else None
    except ValueError:
        raise WizardError(f"The settings of {release!r} could not be read, so nothing was changed.") from None
    if found is None:
        return {}
    if not isinstance(found, dict):
        raise WizardError(f"The settings of {release!r} are not a set of named values, so nothing was changed.")
    return found


def inspect_old_release(cluster: Cluster, choices: RestoreChoices) -> None:
    """Read, before any step, what the restored release must copy from the old one.  Read-only; anything unclear is a plain stop."""
    status = _helm_status(cluster, choices, choices.release)
    if status != "deployed":
        raise WizardError(f"The release {choices.release!r} in namespace {choices.namespace!r} is {'not installed' if status == 'absent' else 'in state ' + status}, so there is nothing safe to restore from. "
                          f"Nothing was changed. Check the names with `helm list --namespace {choices.namespace}`, or name them with --release and --namespace.")
    choices.values = _helm_values(cluster, choices, choices.release)
    if choices.values.get("fullnameOverride"):
        raise WizardError("The old release sets fullnameOverride, so a second release would get the same names and collide with it. Nothing was changed. Restore by hand as in the guide's expert section, naming the objects yourself.")
    workload = fullname(choices.release, choices.values)
    if workload != choices.release:
        raise WizardError(f"The old release's controller is named {workload!r}, not {choices.release!r}; this command supports releases whose workload carries the release name. Nothing was changed. Restore by hand as in the guide's expert section.")
    sts = _get(cluster, choices, "statefulset", workload)
    if sts is None:
        raise WizardError(f"The StatefulSet {workload!r} was not found, so the old controller cannot be identified. Nothing was changed.")
    template = (sts.get("spec") or {}).get("template", {}).get("spec", {})
    choices.image = _container_image(template)
    if not choices.image:
        raise WizardError(f"The image of {workload!r} could not be read from its StatefulSet, so the restore pods cannot use the same one. Nothing was changed.")
    secrets = template.get("imagePullSecrets") or []
    choices.pull_secrets = [str(item["name"]) for item in secrets if isinstance(item, dict) and isinstance(item.get("name"), str)]
    projects = choices.values.get("projects") or {}
    choices.project_claim = str(projects.get("existingClaim") or f"{workload}-projects"[:63].rstrip("-"))
    claim = _get(cluster, choices, "pvc", state_claim(workload))
    if claim is None:
        raise WizardError(f"The old state claim {state_claim(workload)!r} was not found, so there is nothing to restore from. Nothing was changed.")
    spec = claim.get("spec") or {}
    choices.old_size = str(((spec.get("resources") or {}).get("requests") or {}).get("storage") or "")
    choices.storage_class = str(spec.get("storageClassName") or "")
    if quantity_bytes(choices.old_size) is None:
        raise WizardError(f"The size of the old state claim could not be read ({choices.old_size!r}), so the restored claim cannot be sized at least as large. Nothing was changed.")


# ----------------------------------------------------------------------------- the pods and files the steps make


def _override(choices: RestoreChoices, name: str, mounts: Sequence[tuple[str, str, str, bool]]) -> str:
    """The strategic-merge override of a short-lived pod: each mount is (volume name, claim, path, read-only)."""
    spec: dict[str, Any] = {"securityContext": {"fsGroup": FS_GROUP},
                            "volumes": [{"name": volume, "persistentVolumeClaim": {"claimName": claim, **({"readOnly": True} if read_only else {})}} for volume, claim, _path, read_only in mounts],
                            "containers": [{"name": name, "volumeMounts": [{"mountPath": path, "name": volume, **({"readOnly": True} if read_only else {})} for volume, _claim, path, read_only in mounts]}]}
    if choices.pull_secrets:
        spec["imagePullSecrets"] = [{"name": item} for item in choices.pull_secrets]
    return json.dumps({"spec": spec}, separators=(", ", ": "))


def _run_pod_argv(cluster: Cluster, choices: RestoreChoices, name: str, mounts: Sequence[tuple[str, str, str, bool]], command: Sequence[str], *, shell_command: bool = False) -> list[str]:
    return cluster.kubectl("run", name, "--namespace", choices.namespace, f"--image={choices.image}", "--image-pull-policy=IfNotPresent", "--rm", "-i", "--restart=Never",
                           "--override-type=strategic", f"--overrides={_override(choices, name, mounts)}", *(["--command"] if shell_command else []), "--", *command)


def old_claim(choices: RestoreChoices) -> str:
    return state_claim(choices.release)


def new_claim(choices: RestoreChoices) -> str:
    return state_claim(choices.new_release)


def planner_argv(cluster: Cluster, choices: RestoreChoices) -> list[str]:
    name = f"{choices.new_release}-restore-planner"
    mounts = [("backup", old_claim(choices), SOURCE_MOUNT, True), ("target", new_claim(choices), TARGET_MOUNT, False)]
    return _run_pod_argv(cluster, choices, name, mounts, ["--json", "restore", "plan", "--from", f"{SOURCE_MOUNT}/{choices.backup_path}", "--into", PLAN_TARGET])


def copy_script(old: str = "/old", target: str = "/target") -> str:
    """The fixed script of the copy pod (the paths are constants; nothing typed reaches it).  The restore.sh rule: never over a path the restore wrote; config/ is carried only when the
    restore wrote none, and the copy stops when neither side has config/controller.json."""
    items = " ".join(KEEP_BESIDE_PATHS)
    return (f'set -e; mkdir -p {target}/.runtime/state; chmod 0700 {target}/.runtime; '
            f'if [ ! -f {target}/config/controller.json ]; then '
            f'if [ -f {old}/config/controller.json ]; then mkdir -p {target}/config; '
            f'for entry in {old}/config/* {old}/config/.[!.]*; do [ -e "$entry" ] || continue; [ -e "{target}/config/$(basename "$entry")" ] && continue; cp -a "$entry" {target}/config/; done; '
            f'echo "carried config/ from the old volume"; '
            f'else echo "STOP: neither the backup nor the old volume has config/controller.json"; exit 1; fi; '
            f'else for entry in {old}/config/* {old}/config/.[!.]*; do [ -e "$entry" ] || continue; [ -e "{target}/config/$(basename "$entry")" ] || echo "config not copied: $(basename "$entry")"; done; fi; '
            f'for item in {items}; do if [ -e "{old}/$item" ]; then if [ -e "{target}/$item" ]; then echo "kept as restored: $item"; '
            f'else mkdir -p "$(dirname "{target}/$item")"; cp -a "{old}/$item" "{target}/$item"; echo "copied $item"; fi; else echo "not in the old volume: $item"; fi; done')


def copy_argv(cluster: Cluster, choices: RestoreChoices) -> list[str]:
    name = f"{choices.new_release}-copy-state"
    mounts = [("old", old_claim(choices), "/old", True), ("target", new_claim(choices), "/target", False)]
    return _run_pod_argv(cluster, choices, name, mounts, ["sh", "-c", copy_script()], shell_command=True)


def _write_private(root: Path, name: str, text: str) -> Path:
    """A file in the state folder (0700), mode 0600, replaced in one step; never through a link."""
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(root, 0o700)
    path = root / name
    if path.is_symlink():
        raise WizardError(f"{path} is a link, so it was not written. Remove the link or choose another --state-root. Nothing was changed.")
    temporary = root / f".{name}.new"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.replace(temporary, path)
    return path


def render_values(choices: RestoreChoices, *, restoring: bool) -> dict[str, Any]:
    """The old release's own settings, with only what the restore changes: for the Job render, the restore keys on; for the restored release, restore and backup off and the old project claim."""
    values = copy.deepcopy(choices.values)
    if restoring:
        values["restore"] = {"enabled": True, "sourceClaim": old_claim(choices), "targetClaim": new_claim(choices), "backupPath": choices.backup_path,
                             "confirmDigest": choices.plan_digest, "expectedSha256": choices.expected_sha256}
        if choices.accept_unverified_config:
            values["restore"]["acceptUnverifiedConfig"] = True
    else:
        values["restore"] = {"enabled": False}
        values["backup"] = {**(values.get("backup") or {}), "enabled": False}
        values["projects"] = {**(values.get("projects") or {}), "existingClaim": choices.project_claim}
    return values


def _read_record(path: Path) -> dict[str, Any] | None:
    try:
        if path.is_file() and not path.is_symlink():
            found = json.loads(path.read_text(encoding="utf-8"))
            return found if isinstance(found, dict) else None
    except (OSError, ValueError):
        pass
    return None


def _is_stamp(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{32}", value) is not None


def plan_handover(cluster: Cluster, choices: RestoreChoices) -> None:
    """Decide, before any step, whether the restored release is handed over to ``forgecommand setup kubernetes``; read-only.  It is only when the old release is that setup's own (its record in the
    setup state folder names this release, namespace and context with the stamp the release carries), its settings are exactly what that setup writes, and the new release's workload is named like
    the release.  Anything else leaves ``handover`` empty and ``handover_note`` says why.  A hand-over decided in an earlier run (``handover.json``) is kept, so --resume goes on with the same stamp."""
    def no(reason: str) -> None:
        choices.handover = None
        choices.handover_note = (f"The restored release was not handed over to `forgecommand setup kubernetes` because {reason}. It runs as installed; later changes to it are "
                                 f"`helm upgrade {choices.new_release} --namespace {choices.namespace}` by hand.")

    values = choices.values
    old_stamp = (values.get("podAnnotations") or {}).get(STAMP_ANNOTATION) if isinstance(values.get("podAnnotations"), dict) else None
    if not _is_stamp(old_stamp):
        return no(f"the old release {choices.release!r} was not made by `forgecommand setup kubernetes`")
    try:
        candidate = stored_shape(values, choices.namespace, choices.new_release)
        if build_values(stored_shape(values, choices.namespace, choices.release), str(old_stamp)) != values:
            raise ValueError("shape")
        candidate.projects_claim = choices.project_claim
    except (ValueError, KeyError, TypeError, AttributeError):
        return no(f"the settings of the old release {choices.release!r} are not exactly the ones that setup writes")
    if fullname(choices.new_release, values) != choices.new_release:
        return no(f"the controller of a release named {choices.new_release!r} would be named {fullname(choices.new_release, values)!r}; give --new-release a name that holds \"forgecommand\"")
    kept = _read_record(choices.state_root / HANDOVER_RECORD)
    status = _helm_status(cluster, choices, choices.new_release)
    if kept and (kept.get("release"), kept.get("new_release"), kept.get("namespace"), kept.get("context")) == (choices.release, choices.new_release, choices.namespace, choices.context) \
            and _is_stamp(kept.get("stamp")):
        stamp = str(kept["stamp"])
        if status == "deployed" and (_helm_values(cluster, choices, choices.new_release).get("podAnnotations") or {}).get(STAMP_ANNOTATION) != stamp:
            return no(f"the installed release {choices.new_release!r} does not carry the stamp this run picked for it")
    else:
        if status != "absent":
            return no(f"the release {choices.new_release!r} was installed before this run could hand it over")
        record = _read_record(choices.setup_root / STAMP_RECORD)
        if not record or (record.get("release"), record.get("namespace"), record.get("context"), record.get("stamp")) != (choices.release, choices.namespace, choices.context, old_stamp):
            return no(f"the setup state folder {choices.setup_root} has no record that `forgecommand setup kubernetes` made {choices.release!r} in this context and namespace "
                      "(name another folder with --setup-state-root if it kept its record elsewhere)")
        stamp = secrets.token_hex(16)
    choices.handover, choices.handover_note = HandOver(candidate, stamp), ""


def handover_done(choices: RestoreChoices) -> bool:
    """True when the setup state folder already names the restored release with this stamp and holds exactly its values."""
    if choices.handover is None:
        return True
    record = _read_record(choices.setup_root / STAMP_RECORD)
    values = choices.setup_root / VALUES_NAME
    try:
        same = values.is_file() and not values.is_symlink() and values.read_text(encoding="utf-8") == choices.handover.values_text()
    except OSError:
        same = False
    return bool(same and record and (record.get("release"), record.get("namespace"), record.get("context"), record.get("stamp"))
                == (choices.new_release, choices.namespace, choices.context, choices.handover.stamp))


def perform_handover(choices: RestoreChoices, say: Callable[[str], None]) -> None:
    """Make the setup state folder name the restored release: the previous record and values are kept as *.before-restore (never over a copy of a state this run already replaced), then the values,
    then the record last, so a run that stops half way finds the hand-over not done and does it again."""
    handover = choices.handover
    if handover is None or handover_done(choices):
        return
    root = choices.setup_root
    record_path, values_path = root / STAMP_RECORD, root / VALUES_NAME
    record = _read_record(record_path)
    for path, keep in ((record_path, record is None or record.get("release") != choices.new_release), (values_path, True)):
        try:
            if path.is_file() and not path.is_symlink():
                text = path.read_text(encoding="utf-8")
                if keep and (path != values_path or text != handover.values_text()):
                    _write_setup_private(root, path.name + BEFORE_RESTORE, text)
        except OSError:
            raise WizardError(f"{path} could not be read, so the restored release was not handed over to `forgecommand setup kubernetes`. It runs as installed. "
                              f"Check that you can read {root}, then run `{RESTORE_RESUME_COMMAND}` again.") from None
    _write_setup_private(root, VALUES_NAME, handover.values_text())
    _write_setup_private(root, STAMP_RECORD, json.dumps({"release": choices.new_release, "namespace": choices.namespace, "context": choices.context, "stamp": handover.stamp}, indent=2) + "\n")
    say(f"The restored release {choices.new_release!r} is now the one `forgecommand setup kubernetes` manages: {root} names it (the previous {STAMP_RECORD} and {VALUES_NAME} are kept "
                f"as *{BEFORE_RESTORE}). Run `forgecommand setup kubernetes` for later changes such as an image upgrade.")


def late_handover(cluster: Cluster, choices: RestoreChoices) -> HandOver | None:
    """After the old release is gone, the hand-over this restore decided (``handover.json``), rebuilt from the restored release's own settings; None when this restore decided none.
    Raises when one was decided but the installed release no longer matches it, so a resume never reports nothing left to do while the setup state folder still names the removed release."""
    kept = _read_record(choices.state_root / HANDOVER_RECORD)
    if not kept or (kept.get("release"), kept.get("new_release"), kept.get("namespace"), kept.get("context")) != (choices.release, choices.new_release, choices.namespace, choices.context) \
            or not _is_stamp(kept.get("stamp")):
        return None
    stamp = str(kept["stamp"])
    values = _helm_values(cluster, choices, choices.new_release)
    try:
        candidate = stored_shape(values, choices.namespace, choices.new_release)
        if build_values(candidate, stamp) != values:
            raise ValueError("shape")
    except (ValueError, KeyError, TypeError, AttributeError):
        raise WizardError(f"The restored release {choices.new_release!r} was not handed over to `forgecommand setup kubernetes` because its settings are no longer the ones this restore installed "
                          f"(see `helm get values {choices.new_release} -n {choices.namespace}`). It runs as installed; later changes to it are `helm upgrade {choices.new_release} "
                          f"--namespace {choices.namespace}` by hand. {choices.setup_root} is unchanged.") from None
    return HandOver(candidate, stamp)


def claim_manifest(choices: RestoreChoices) -> dict[str, Any]:
    spec: dict[str, Any] = {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": choices.old_size}}}
    if choices.storage_class:
        spec["storageClassName"] = choices.storage_class
    return {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": new_claim(choices), "annotations": {CREATED_BY_ANNOTATION: CREATED_BY}}, "spec": spec}


def job_name(choices: RestoreChoices) -> str:
    return f"{choices.release}-restore"


# ----------------------------------------------------------------------------- the steps


def _decline(what: str) -> WizardError:
    return WizardError(f"You chose not to {what}, so nothing was changed by this step. Run `{RESTORE_RESUME_COMMAND}` when you are ready.")


def _old_stays_stopped(cluster: Cluster, choices: RestoreChoices) -> None:
    """Checked before a step that touches the old volume or the project checkouts: the old controller is still at zero and its pod is gone."""
    sts = _get(cluster, choices, "statefulset", choices.release)
    if sts is None or (sts.get("spec") or {}).get("replicas") != 0 or _get(cluster, choices, "pod", f"{choices.release}-0") is not None:
        raise WizardError(f"The old controller {choices.release!r} is running (or could not be shown stopped). While it runs, the volume you are restoring from can change under the copy and two controllers "
                          f"would share the project checkouts, so nothing was changed. Stop it again (the first step does that), then run `{RESTORE_RESUME_COMMAND}`. "
                          f"A `helm upgrade {choices.release}` starts it again; do not run one during a restore.")


def _stop_old_step(cluster: Cluster, choices: RestoreChoices) -> Step:
    target = f"statefulset/{choices.release}"
    scale = cluster.kubectl("scale", target, "--namespace", choices.namespace, "--replicas=0")
    wait = cluster.kubectl("wait", "--for=delete", f"pod/{choices.release}-0", "--namespace", choices.namespace, "--timeout=5m")

    def check(_context: StepContext) -> FactResult:
        sts = _get(cluster, choices, "statefulset", choices.release)
        if sts is None:
            raise WizardError(f"The old controller {choices.release!r} was not found. Nothing was changed. Check the names, then run `{RESTORE_RESUME_COMMAND}` again.")
        if (sts.get("spec") or {}).get("replicas") != 0:
            return FactResult(False, f"the old controller {choices.release!r} is running; it must be stopped before anything is copied")
        if _get(cluster, choices, "pod", f"{choices.release}-0") is not None:
            return FactResult(False, f"the old controller is set to zero but its pod {choices.release}-0 is still there")
        return FactResult(True, f"the old controller {choices.release!r} is at zero replicas and its pod is gone")

    def act(context: StepContext) -> None:
        context.say("The old volume can be mounted by one pod at a time, and stopping the controller keeps it from changing while it is copied. Its data is kept; nothing is deleted.")
        _show_argv(context, scale, wait)
        if not context.confirm_plan(f"Stop the old controller {choices.release!r}?", verb="stop it"):
            raise _decline("stop the old controller")
        code, _out, err = cluster.run(scale)
        if code != 0:
            raise WizardError(f"The old controller could not be stopped ({_brief(err)}). Nothing was copied. Check that you may scale workloads in {choices.namespace!r}, then choose retry.")
        code, _out, err = cluster.run(wait)
        if code != 0 and "not found" not in err.lower():
            raise WizardError(f"The old controller's pod did not go away within 5 minutes ({_brief(err)}). Nothing was copied. Look at it with `kubectl describe pod {choices.release}-0 -n {choices.namespace}`, then choose retry.")

    return Step("restore-stop-old", "Stop the old controller", "prerequisites", check, act)


def _claim_step(cluster: Cluster, choices: RestoreChoices) -> Step:
    apply = cluster.kubectl("apply", "--namespace", choices.namespace, "-f", str(choices.state_root / "restored-claim.json"))

    def check(_context: StepContext) -> FactResult:
        claim = _get(cluster, choices, "pvc", new_claim(choices))
        if claim is None:
            return FactResult(False, f"the restored claim {new_claim(choices)!r} does not exist yet")
        made_here = ((claim.get("metadata") or {}).get("annotations") or {}).get(CREATED_BY_ANNOTATION) == CREATED_BY
        if not made_here:
            raise WizardError(f"A claim named {new_claim(choices)!r} already exists and was not made by this command, so it may hold data. Nothing was changed. "
                              f"Name another --new-release, or delete that claim yourself if you know it is empty.")
        size = quantity_bytes(str((((claim.get("spec") or {}).get("resources") or {}).get("requests") or {}).get("storage") or ""))
        if size is None or size < (quantity_bytes(choices.old_size) or 0):
            raise WizardError(f"The restored claim {new_claim(choices)!r} is smaller than the old one ({choices.old_size}), so the data may not fit. Delete that empty claim and run `{RESTORE_RESUME_COMMAND}` again.")
        return FactResult(True, f"the restored claim {new_claim(choices)!r} exists, as large as the old one")

    def act(context: StepContext) -> None:
        if check(context).done:         # the engine turns a refusal raised by the check into "not done"; raise it again here so a claim that is not ours is never touched
            return
        _write_private(choices.state_root, "restored-claim.json", json.dumps(claim_manifest(choices), indent=2) + "\n")
        context.say(f"A new, empty volume claim {new_claim(choices)!r}, {choices.old_size}, the same storage class as the old one ({choices.storage_class or 'the cluster default'}). "
                    "It stays Pending until a pod uses it on a storage class that binds late; that is normal.")
        _show_argv(context, apply)
        if not context.confirm_plan("Create the restored claim?", verb="create it"):
            raise _decline("create the restored claim")
        code, _out, err = cluster.run(apply)
        if code != 0:
            raise WizardError(f"The restored claim could not be created ({_brief(err)}). Nothing else was changed. Check that you may create claims in {choices.namespace!r}, then choose retry.")

    return Step("restore-claim", "Create the restored volume claim", "install and configure", check, act)


def _job_state(cluster: Cluster, choices: RestoreChoices) -> str:
    """``absent``, ``succeeded``, ``failed`` or ``running`` for this restore's Job.  The Job's name is fixed by the chart (<old release>-restore), so a Job left by an earlier restore
    into another claim would otherwise be taken for this one: a Job that does not mount this restore's claim as its target is refused."""
    job = _get(cluster, choices, "job", job_name(choices))
    if job is None:
        return "absent"
    volumes = (((job.get("spec") or {}).get("template") or {}).get("spec") or {}).get("volumes") or []
    claims = [(item.get("persistentVolumeClaim") or {}).get("claimName") for item in volumes if isinstance(item, dict) and item.get("name") == "target"]
    if claims != [new_claim(choices)]:
        raise WizardError(f"A restore Job {job_name(choices)!r} from another restore exists (it does not restore into {new_claim(choices)!r}). It would be taken for this one, so nothing was changed. "
                          f"Read its log with `kubectl logs job/{job_name(choices)} -n {choices.namespace}`, delete it with `kubectl delete job {job_name(choices)} -n {choices.namespace}`, then run `{RESTORE_RESUME_COMMAND}` again.")
    state = job.get("status") or {}
    if (state.get("succeeded") or 0) >= 1:
        return "succeeded"
    if (state.get("failed") or 0) >= 1:
        return "failed"
    return "running"


def _restored_installed(cluster: Cluster, choices: RestoreChoices) -> bool:
    return _helm_status(cluster, choices, choices.new_release) == "deployed"


def _retire_job(cluster: Cluster, choices: RestoreChoices, context: StepContext) -> None:
    """After the restored release is installed: keep the finished Job's log in the state folder, then delete the Job (kubectl made it, so no release owns it)."""
    if _job_state(cluster, choices) == "absent":
        return
    code, logs, err = cluster.run(cluster.kubectl("logs", f"job/{job_name(choices)}", "--namespace", choices.namespace))
    if code != 0:
        context.warn(f"The restore Job's log could not be read ({_brief(err)}), so the Job was left in place. Delete it yourself with `kubectl delete job {job_name(choices)} -n {choices.namespace}` once you have no need of it.")
        return
    path = _write_private(choices.state_root, "restore-job.log", logs)
    code, _out, err = cluster.run(cluster.kubectl("delete", "job", job_name(choices), "--namespace", choices.namespace))
    if code != 0:
        context.warn(f"The restore Job could not be deleted ({_brief(err)}); its log is saved in {path}. Delete it yourself with `kubectl delete job {job_name(choices)} -n {choices.namespace}`.")
        return
    context.say(f"The restore Job's log is saved in {path} and the Job is deleted.")


def _plan_step(cluster: Cluster, choices: RestoreChoices) -> Step:
    argv = planner_argv(cluster, choices)

    def check(_context: StepContext) -> FactResult:
        if choices.plan_digest:
            return FactResult(True, "the plan was read in this run and the digest you gave matches the backup")
        if _restored_installed(cluster, choices) or _job_state(cluster, choices) == "succeeded":
            return FactResult(True, "the restore has already run, so the plan is not needed again")
        return FactResult(False, "the backup has not been planned yet")

    def act(context: StepContext) -> None:
        _job_state(cluster, choices)        # refuses a Job left by another restore before anything is planned
        context.say("A short-lived pod mounts the old volume read-only and the new claim and prints the plan. It writes nothing.")
        _show_argv(context, argv)
        if not context.confirm_plan("Plan the restore?", verb="plan it"):
            raise _decline("plan the restore")
        code, out, err = cluster.run(argv)
        plan = _json_text(out)
        if code != 0 or plan is None:
            raise WizardError(f"The restore plan could not be made ({_brief(err or out)}). Nothing was changed. Check that --backup-path {choices.backup_path!r} is a backup folder inside the old volume, then choose retry.")
        digest, database, manifest = plan.get("plan_digest"), plan.get("database_sha256"), plan.get("manifest_sha256")
        if not (isinstance(digest, str) and _SHA.fullmatch(digest) and isinstance(database, str)):
            raise WizardError("The restore plan did not name a plan digest and a database digest, so it cannot be trusted. Nothing was changed.")
        context.say(f"plan_digest: {digest}")
        if isinstance(manifest, str):
            context.say(f"manifest_sha256: {manifest}")
        context.say(f"database_sha256: {database}")
        context.say(f"starts_emergency_stopped: {plan.get('starts_emergency_stopped')}")
        # As `forgecommand restore`: the manifest SHA-256 proves every file (the manifest lists each file's SHA-256); the database SHA-256 proves the database only.
        if isinstance(manifest, str) and choices.expected_sha256 == manifest:
            proves = "manifest"
        elif choices.expected_sha256 == database:
            proves = "database"
        else:
            raise WizardError(f"The backup's manifest digest is {manifest or '(not shown)'} and its database digest is {database}; neither is the {choices.expected_sha256} you gave, "
                              "so this is not the backup you made. Nothing was restored. Check --backup-path, and the digest you wrote down when you made the backup.")
        authenticated = bool((plan.get("authentication") or {}).get("authenticated"))
        unverified = [item for item in plan.get("unverified_files") or [] if isinstance(item, dict) and isinstance(item.get("path"), str)]
        choices.accept_unverified_config = False
        if proves == "database" and not authenticated and unverified:
            _ask_unverified_config(context, unverified)
            choices.accept_unverified_config = True
        listed = plan.get("copy_by_hand_from_the_old_runtime_directory")
        if listed:
            context.say(f"A backup never holds these; the copy step carries them from the old volume: {_brief(json.dumps(listed))}")
        choices.plan_digest = digest

    return Step("restore-plan", "Plan the restore and check the backup's digest", "install and configure", check, act)


def _ask_unverified_config(context: StepContext, unverified: list[dict[str, Any]]) -> None:
    """The backup cannot be authenticated and the person gave its database digest, which proves only the database: show the configuration and documents
    it would put back, and ask before the Job may restore them (restore.acceptUnverifiedConfig).  No yes, nothing is restored."""
    context.warn("This backup cannot be authenticated here, and the digest you gave is its database digest, which proves only the database. Nothing proves the "
                 "configuration and documents below. A changed config/controller.json could name another program for the controller to start, so read them first.")
    for item in unverified:
        context.say(f"  {item['path']} (sha256 {item.get('sha256')}, {item.get('size')} bytes)")
        for setting in item.get("program_and_endpoint_settings") or []:
            context.say(f"      sets {setting}")
    try:
        said = context.confirm_each("Restore this configuration and these documents too?", ACCEPT_UNVERIFIED_KEY, verb="restore them")
    except NeedsInteractive:
        raise NeedsInteractive(
            f"this backup's configuration and documents ({', '.join(item['path'] for item in unverified[:8])}) are proven only by the manifest digest, and you gave the database digest. "
            f"Nothing was restored. Run `{RESTORE_RESUME_COMMAND}` at a terminal to read them and answer, or run `{RESTORE_COMMAND}` again with --expected-sha256 set to the "
            "manifest digest you wrote down when you made the backup.") from None
    if not said:
        raise _decline("restore configuration and documents that nothing proves (give the manifest digest with --expected-sha256 instead)")


def _run_step(cluster: Cluster, choices: RestoreChoices) -> Step:
    def check(_context: StepContext) -> FactResult:
        state = _job_state(cluster, choices)
        if _restored_installed(cluster, choices) and state == "absent":
            return FactResult(True, "the restore Job finished earlier and was cleaned up after the restored release was installed")
        if state == "succeeded":
            return FactResult(True, f"the restore Job {job_name(choices)!r} finished")
        if state == "failed":
            return FactResult(False, f"the restore Job {job_name(choices)!r} failed earlier")
        return FactResult(False, f"the restore Job {job_name(choices)!r} has {'not run' if state == 'absent' else 'not finished'}")

    def act(context: StepContext) -> None:
        state = _job_state(cluster, choices)
        if state == "failed":
            raise WizardError(f"The restore Job {job_name(choices)!r} failed earlier, and the restored claim may hold part of a restore. Nothing was changed now. Read why with `kubectl logs job/{job_name(choices)} -n {choices.namespace}`; "
                              f"then delete the Job and the restored claim {new_claim(choices)!r} (both are empty or partial; the old volume is untouched) and run `{RESTORE_COMMAND}` again.")
        _old_stays_stopped(cluster, choices)
        if not choices.plan_digest:
            raise WizardError(f"There is no confirmed plan digest in this run. Run `{RESTORE_RESUME_COMMAND}` so the plan step runs first.")
        values_path = _write_private(choices.state_root, "restore-job-values.json", json.dumps(render_values(choices, restoring=True), indent=2) + "\n")
        render = cluster.helm("template", choices.release, choices.chart, "--namespace", choices.namespace, "-f", str(values_path), "--show-only", "templates/restore-job.yaml")
        apply = cluster.kubectl("apply", "--namespace", choices.namespace, "-f", str(choices.state_root / "restore-job.yaml"))
        wait = cluster.kubectl("wait", "--for=condition=complete", f"job/{job_name(choices)}", "--namespace", choices.namespace, f"--timeout={JOB_WAIT}")
        context.say("The chart's restore Job alone is rendered and applied. The old release is not upgraded, so the old controller stays at zero for the whole restore.")
        _show_argv(context, render, apply, wait)
        if not context.confirm_plan("Run the restore Job?", verb="run it"):
            raise _decline("run the restore Job")
        code, out, err = cluster.run(render)
        if code != 0 or "kind: Job" not in out:
            raise WizardError(f"The chart's restore Job could not be rendered ({_brief(err)}). Nothing was changed. Check --chart and the settings, then choose retry.")
        _write_private(choices.state_root, "restore-job.yaml", out)
        code, _out, err = cluster.run(apply)
        if code != 0:
            raise WizardError(f"The restore Job could not be created ({_brief(err)}). Nothing was restored. Check that you may create Jobs in {choices.namespace!r}, then choose retry.")
        code, _out, err = cluster.run(wait)
        if code != 0:
            _c, logs, _e = cluster.run(cluster.kubectl("logs", f"job/{job_name(choices)}", "--namespace", choices.namespace, "--tail=20"))
            raise WizardError(f"The restore Job did not finish ({_brief(err)}). {_brief(logs)} The old volume is untouched. Read the whole log with `kubectl logs job/{job_name(choices)} -n {choices.namespace}`; "
                              f"if the Job failed, delete it and the restored claim {new_claim(choices)!r} and run `{RESTORE_COMMAND}` again.")

    return Step("restore-run", "Run the restore Job", "install and configure", check, act)


def _copy_step(cluster: Cluster, choices: RestoreChoices) -> Step:
    def check(_context: StepContext) -> FactResult:
        if choices.copied:
            return FactResult(True, "the state was copied in this run")
        if _helm_status(cluster, choices, choices.new_release) == "deployed":
            return FactResult(True, f"the restored release {choices.new_release!r} is already installed on the copied state")
        return FactResult(False, "what a backup does not hold has not been copied from the old volume yet")

    def act(context: StepContext) -> None:
        _old_stays_stopped(cluster, choices)
        argv = copy_argv(cluster, choices)
        context.say("A short-lived pod mounts the old volume read-only and the restored one, and copies what a backup never holds (the machine authority, the credential key, sign-in files, requests, "
                    "earlier backups, the agent program) and config/. It never writes over a file the restore wrote, and it stops if neither side has config/controller.json.")
        _show_argv(context, argv)
        if not context.confirm_plan("Copy that state?", verb="copy it"):
            raise _decline("copy the state")
        code, out, err = cluster.run(argv)
        lines = [line.strip() for line in out.splitlines() if line.strip()]
        if any(line.startswith("STOP:") for line in lines):
            raise WizardError("Neither the restored volume nor the old volume has config/controller.json, so the restored controller would start on the image's default configuration. Nothing more was copied. "
                              "Make a backup that holds the configuration on the old install (`forgecommand backup create --include-config`), then run the restore again from that backup.")
        if code != 0:
            raise WizardError(f"The copy did not finish ({_brief(err or out)}). The restored volume is kept as it is and the old volume is untouched. Choose retry; files already copied are kept, not overwritten.")
        for line in lines:
            context.say(line)
        left = [line.removeprefix("config not copied: ") for line in lines if line.startswith("config not copied: ")]
        if left:
            context.warn("These config files are in the old volume but were not copied, because the restore wrote its own config/: " + ", ".join(left) + ". Copy any you still need by hand.")
        choices.copied = True

    return Step("restore-copy", "Copy the rest of the state from the old volume", "install and configure", check, act)


def _install_step(cluster: Cluster, choices: RestoreChoices) -> Step:
    def check(_context: StepContext) -> FactResult:
        status = _helm_status(cluster, choices, choices.new_release)
        if status == "absent":
            return FactResult(False, f"the restored release {choices.new_release!r} is not installed")
        if status != "deployed":
            raise WizardError(f"The restored release {choices.new_release!r} exists in state {status}. Nothing was changed. Look at it with `helm status {choices.new_release} -n {choices.namespace}`; "
                              f"remove it with `helm uninstall {choices.new_release} -n {choices.namespace}` once you have read why (its claim is kept), then run `{RESTORE_RESUME_COMMAND}` again.")
        if not handover_done(choices):
            return FactResult(False, f"the restored release {choices.new_release!r} is installed but not yet handed over to `forgecommand setup kubernetes`")
        return FactResult(True, f"the restored release {choices.new_release!r} is installed" + (" and handed over to `forgecommand setup kubernetes`" if choices.handover else ""))

    def act(context: StepContext) -> None:
        if _helm_status(cluster, choices, choices.new_release) == "deployed":
            perform_handover(choices, context.say)
            return
        _old_stays_stopped(cluster, choices)
        values = choices.handover.values() if choices.handover else render_values(choices, restoring=False)
        path = _write_private(choices.state_root, "restored-values.json", json.dumps(values, indent=2) + "\n")
        argv = cluster.helm("install", choices.new_release, choices.chart, "--namespace", choices.namespace, "-f", str(path), "--wait", "--timeout", INSTALL_TIMEOUT)
        if choices.handover:
            context.say(f"The restored release uses the settings from {path}, in the form `forgecommand setup kubernetes` writes (the old release's own settings, restore and backup off, the old project checkouts "
                        f"in claim {choices.project_claim!r}), so that setup can manage it afterward.")
        else:
            context.say(f"The restored release uses the old release's settings from {path} with restore and backup off, and keeps the old project checkouts (claim {choices.project_claim!r}).")
            context.say(choices.handover_note)
        _show_argv(context, argv)
        if not context.confirm_plan("Install the restored release?", verb="install it"):
            raise _decline("install the restored release")
        if choices.handover:
            _write_private(choices.state_root, HANDOVER_RECORD, json.dumps({"release": choices.release, "new_release": choices.new_release, "namespace": choices.namespace,
                                                                             "context": choices.context, "stamp": choices.handover.stamp}, indent=2) + "\n")
        code, _out, err = cluster.run(argv)
        if code == 0:
            _retire_job(cluster, choices, context)
        if code != 0:
            raise WizardError(f"The restored release could not be installed ({_brief(err)}). The restored volume and the old release are untouched. Look at `kubectl describe pod {choices.new_release}-0 -n {choices.namespace}`, "
                              f"then run `{RESTORE_RESUME_COMMAND}` again.")
        perform_handover(choices, context.say)

    return Step("restore-install", "Install the restored release", "service and readiness", check, act)


def clear_command(cluster: Cluster, choices: RestoreChoices) -> str:
    return " ".join(shlex.quote(part) for part in cluster.kubectl("exec", f"{choices.new_release}-0", "--namespace", choices.namespace, "--", "forgecommand-entrypoint", "clear-emergency-stop", "--reason", "Restore complete"))


def _health_step(cluster: Cluster, choices: RestoreChoices) -> Step:
    pod = f"{choices.new_release}-0"

    def check(context: StepContext) -> FactResult:
        got = _get(cluster, choices, "pod", pod)
        ready = any(isinstance(item, dict) and item.get("type") == "Ready" and item.get("status") == "True" for item in ((got or {}).get("status") or {}).get("conditions") or [])
        if not ready:
            return FactResult(False, f"the restored pod {pod} is not ready")
        code, out, err = cluster.run(cluster.kubectl("exec", pod, "--namespace", choices.namespace, "--", "forgecommand-entrypoint", "--json", "status"))
        if code != 0 or _json_text(out) is None:
            return FactResult(False, f"`forgecommand-entrypoint status` in the restored pod did not answer ({_brief(err or out)}), so the restored database could not be checked")
        # A controller that never made a machine authority or a credential key has none: only what exists is checked (the real stat's error text and kubectl's own lines are not parsed).
        code, out, err = cluster.run(cluster.kubectl("exec", pod, "--namespace", choices.namespace, "--", "sh", "-c", PRIVATE_MODES_SCRIPT, "sh", *PRIVATE_PATHS))
        if code != 0:
            return FactResult(False, f"the private folders could not be checked ({_brief(err or out)})")
        loose = [line for line in out.splitlines() if line.strip() and re.fullmatch(r"[0-7]+", line.split(" ", 1)[0] or "") and int(line.split(" ", 1)[0], 8) & 0o077]
        if loose:
            return FactResult(False, "these are not private (only the controller may use them): " + "; ".join(loose))
        context.say("The restored controller starts emergency-stopped: it is ready but takes no work. Look at the restored data, then clear the stop with:")
        context.say_commands(clear_command(cluster, choices))
        return FactResult(True, f"the restored pod {pod} is ready, its database answers, and the machine authority and credential key are private (or not made yet)")

    def act(_context: StepContext) -> None:
        raise WizardError(f"The restored controller did not pass its checks (above). It was not changed; the old volume is untouched. Look at it with `kubectl logs {pod} -n {choices.namespace}`, then run `{RESTORE_RESUME_COMMAND}` again.")

    return Step("restore-health", "Check the restored controller", "service and readiness", check, act)


def _uninstall_step(cluster: Cluster, choices: RestoreChoices) -> Step:
    argv = cluster.helm("uninstall", choices.release, "--namespace", choices.namespace)

    def check(_context: StepContext) -> FactResult:
        if choices.uninstall_declined:
            return FactResult(True, f"you kept the old release {choices.release!r}; it stays at zero replicas")
        if _helm_status(cluster, choices, choices.release) == "absent":
            return FactResult(True, f"the old release {choices.release!r} is uninstalled")
        return FactResult(False, f"the old release {choices.release!r} is still installed, at zero replicas")

    def act(context: StepContext) -> None:
        context.say(f"Last step, and only if you want it: uninstall the old release {choices.release!r}. Its state claim {old_claim(choices)!r} is kept (Helm never deletes it), and so are the project checkouts "
                    f"({choices.project_claim!r}), which the restored release uses. To delete the old state claim later, run `kubectl delete pvc {old_claim(choices)} -n {choices.namespace}`; that cannot be undone, "
                    f"so only do it once you are sure of the restored controller.")
        _show_argv(context, argv)
        if not context.confirm_plan(f"Uninstall the old release {choices.release!r}?", verb="uninstall it"):
            choices.uninstall_declined = True
            context.say(f"The old release {choices.release!r} was kept, at zero replicas. It must stay at zero: it and the restored release use the same project checkouts, and two controllers must never work on them at once. "
                        f"Any `helm upgrade {choices.release}` sets it back to one pod; stop it again after one.")
            return
        code, _out, err = cluster.run(argv)
        if code != 0:
            raise WizardError(f"The old release could not be uninstalled ({_brief(err)}). It is still at zero replicas. Choose retry, or run `{RESTORE_RESUME_COMMAND}` later.")
        context.say(f"The old release is uninstalled. The old state claim {old_claim(choices)!r} was kept.")

    return Step("restore-uninstall-old", "Uninstall the old release (optional)", "service and readiness", check, act)


def restore_steps(cluster: Cluster, choices: RestoreChoices) -> tuple[Step, ...]:
    return (_stop_old_step(cluster, choices), _claim_step(cluster, choices), _plan_step(cluster, choices), _run_step(cluster, choices), _copy_step(cluster, choices),
            _install_step(cluster, choices), _health_step(cluster, choices), _uninstall_step(cluster, choices))


class RestoreSession(HostSession):
    """The command printed to continue is this restore with the same names, not the install."""

    args_text: str = ""

    def _command(self, *, resume: bool) -> str:
        installed = installed_launcher(self.runner.environment)
        base = RESTORE_COMMAND if installed is None else f"{shlex.quote(installed)} setup kubernetes restore"
        return base + (" --resume" if resume else "") + self.args_text


def _validate(*, namespace: str | None, release: str, new_release: str | None, backup_path: str | None, expected_sha256: str | None) -> tuple[str, str, str, str, str]:
    if not namespace or not _DNS_LABEL.fullmatch(namespace):
        raise WizardError("Name the namespace with --namespace (lower-case letters, digits and dashes, for example forgecommand). Nothing was changed.")
    new = new_release or f"{release}-restored"
    for label, value in (("--release", release), ("--new-release", new)):
        if not _DNS_LABEL.fullmatch(value) or len(value) > 40:
            raise WizardError(f"{label} must be lower-case letters, digits and dashes, at most 40 characters. Nothing was changed.")
    if new == release:
        raise WizardError("--new-release must differ from --release: the restore never changes the old release. Nothing was changed.")
    path = (backup_path or "").lstrip("/")
    if not path or not _PATH.fullmatch(path) or ".." in path.split("/"):
        raise WizardError("Give the backup's folder inside the old volume with --backup-path (for example .runtime/backups/forgecommand-backup-...), with no `..`. Nothing was changed.")
    if not _SHA.fullmatch(expected_sha256 or ""):
        raise WizardError("Give the manifest digest (or the database digest) you wrote down when you made the backup with --expected-sha256 (64 lower-case hex digits). The restore refuses a backup whose digest differs; "
                          "that is the only check that this is the backup you made. Nothing was changed.")
    return namespace, release, new, path, expected_sha256 or ""


def run_from_arguments(*, kubeconfig: str | None, context: str | None, namespace: str | None, release: str, new_release: str | None, backup_path: str | None,
                       expected_sha256: str | None, chart: str | None, answers_path: str | None, plain: bool, state_root: str | None, resume: bool = False,
                       setup_state_root: str | None = None,
                       out: TextIO | None = None, err: TextIO | None = None, env: Mapping[str, str] | None = None, interactive: bool | None = None) -> int:
    """``forgecommand setup kubernetes restore``.  Reads only its own files and the person's kubectl and helm; imports no controller code."""
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    env = dict(os.environ if env is None else env)
    try:
        namespace_, release_, new_, path_, sha_ = _validate(namespace=namespace, release=release, new_release=new_release, backup_path=backup_path, expected_sha256=expected_sha256)
        if state_root is None:
            from .workstation_setup import default_setup_state_root
            root = default_setup_state_root(env) / "kubernetes-restore"
        else:
            root = Path(os.path.abspath(os.path.expanduser(state_root)))
        if setup_state_root is None:
            from .workstation_setup import default_setup_state_root
            setup_root = default_setup_state_root(env) / "kubernetes"
        else:
            setup_root = Path(os.path.abspath(os.path.expanduser(setup_state_root)))
        chart_path = chart or default_chart()
        packed = Path(chart_path)
        if not chart_path or not ((packed / "Chart.yaml").is_file() or (packed.suffix == ".tgz" and packed.is_file())):
            raise WizardError("The Helm chart was not found. Name it with --chart: the folder that holds Chart.yaml, or a packaged chart file ending in .tgz. Nothing was changed.")
        kubeconfig = os.path.abspath(kubeconfig) if kubeconfig is not None else None
        answers: Answers | None = load_answers(Path(answers_path)) if answers_path is not None else None
        cluster = Cluster(kubeconfig or "", context or "", env)
        if not cluster.context:
            code, found, _e = cluster.run(["kubectl", *(["--kubeconfig", cluster.kubeconfig] if cluster.kubeconfig else []), "config", "current-context"])
            if code != 0 or not found.strip():
                raise WizardError("No Kubernetes context is selected, so nothing was changed. Name one with --context (see `kubectl config get-contexts`).")
            cluster.context = found.strip()
        choices = RestoreChoices(namespace_, release_, new_, path_, sha_, os.path.abspath(chart_path), state_root=root, setup_root=setup_root, context=cluster.context)
        args = [("--namespace", namespace_), ("--release", release_), ("--new-release", new_), ("--backup-path", path_), ("--expected-sha256", sha_), ("--chart", choices.chart)]
        args += [("--kubeconfig", kubeconfig)] if kubeconfig else []
        args += [("--context", cluster.context)]
        args += [("--answers", os.path.abspath(answers_path))] if answers_path else []
        args += [("--state-root", str(root))] if state_root is not None else []
        args += [("--setup-state-root", str(setup_root))] if setup_state_root is not None else []
        args_text = "".join(f" {flag} {shlex.quote(value)}" for flag, value in args)
        look = resolve_look(plain, env, out)
        if _helm_status(cluster, choices, release_) == "absent" and _helm_status(cluster, choices, new_) == "deployed":
            choices.handover = late_handover(cluster, choices)
            if not handover_done(choices):        # the run stopped after the install and before the hand-over, and the old release was removed since
                perform_handover(choices, lambda text: print(text, file=out))
            print(f"The old release {release_!r} is already uninstalled and the restored release {new_!r} is installed, so there is nothing left to do.", file=out)
            return 0
        inspect_old_release(cluster, choices)
        plan_handover(cluster, choices)
    except WizardError as exc:
        print(clean(exc), file=err)
        return EXIT_NOT_COMPLETE
    if resume:
        print("Resuming. Every step is checked again against the cluster first; nothing is taken from an earlier run.", file=out)
    if interactive is None:
        interactive = answers is None and bool(getattr(sys.stdin, "isatty", lambda: False)())
    session = RestoreSession(steps=restore_steps(cluster, choices), look=look, out=out, err=err, state_root=root, runner=CommandRunner(env), answers=answers, interactive=interactive,
                             custom_state_root=state_root is not None,
                             completion=lambda: FactResult(True, f"restored: {new_!r} runs on the restored volume, emergency-stopped until you clear the stop. "
                                                  + ("Run `forgecommand setup kubernetes` for later changes: it manages this release now." if choices.handover else choices.handover_note)))
    session.args_text = args_text
    try:
        return run_wizard(session)
    finally:
        session.reset_screen()
