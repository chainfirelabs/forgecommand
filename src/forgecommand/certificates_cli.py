"""``forgecommand certificates list | renew | replace | cluster-pin`` (SOL-MAX H-05 slices h05f1 and h05f2, contract T8).

* ``certificates list``: every certificate this controller holds or trusts for model hosts and workers: the machine authority, the worker listener's, this controller's client
  certificate for each model host, the newest front certificate of each model host, and each pinned certificate.  Subject, sha256, not-after, days left and a state: OK, RENEW SOON (less
  than a third of its life left), EXPIRED, or UNREADABLE (the file is named, never skipped).  Read-only: it never issues, renews or creates anything.
* ``certificates renew ID --plan`` and ``--confirm DIGEST --actor NAME``: issue the controller-issued certificates again now (the worker listener's and an inference client's).  An
  inference client's renewal is *staged* beside the one in use and becomes active when the model host's front confirms it (SOL-MAX H-05 R2); the list row says ``renewal staged, waiting for
  the model host``, and a second renewal is refused while one waits.  The plan
  names what changes and what keeps working; its digest covers the id, the current fingerprint and the current not-after, so a certificate that changed since the plan is refused.
  Every confirm writes an audit record in its own folder ``<runtime_dir>/certificate-changes/<UTC time>-<digest12>-<random>/record.json`` (created exclusively, never shared): first as ``pending`` (before anything changes), then completed with the new fingerprint, or ``failed``.
  The plan digest is checked again once the authority lock is held.
* ``certificates cluster-pin CLUSTER_ID --endpoint ADDRESS:PORT`` (``--pem FILE``, ``--ca-pem FILE`` or ``--discover --accept-first-use``) ``--plan`` and ``--confirm DIGEST --actor NAME --reason TEXT``: add or rotate the pin of
  an in-cluster model server as a new cluster configuration version, through the same ``cluster_change`` that ``cluster change`` uses.  The digest binds the cluster, its current version, the endpoint and the new
  tls; a version that landed since the plan refuses the confirm.  Nothing else changes trust; the cluster takes no steps until ``cluster check`` passes.
* ``certificates replace pin:SHA --plan`` and ``--confirm DIGEST --actor NAME`` (h05f2): replace a pinned certificate with what the server presents now, anchored the way ``setup endpoint add``
  anchors a first pin (``--fingerprint``, ``--pem``, ``--ca-pem`` or ``--discover --accept-first-use``).  Confirm installs the new trust file, rewrites every ``tls`` entry that used the old pin
  (with a backup, put back if the configuration does not load) and keeps the old trust file.

The authority, the model host's front certificates and pinned certificates are not renewed from here; the refusal says why and what to do.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import ssl
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from . import model_change as mc
from . import setup_endpoint as se
from .config import Settings
from .errors import ConductorError
from .file_names import FileNameError, create_person_path
from .inference_policy import TRUST_DIRECTORY
from .machine_ca import MachineAuthority, MachineAuthorityError, StagedInferenceClient, certificate_facts, check_machine_id, pem_to_der, read_certificate_file

CODE = "CERTIFICATES"
RECORD_DIRECTORY = "certificate-changes"
DIGEST = re.compile(r"[0-9a-f]{64}")
ACTOR = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,63}")
STATES = ("OK", "RENEW SOON", "EXPIRED", "UNREADABLE")
RENEWABLE = ("listener", "inference-client:")


def _no(code: str, what: str, why: str, nxt: str) -> mc.ModelChangeRefusal:
    return mc.refuse(f"{CODE}_{code}", what + " Nothing was changed.", why, nxt)


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


def state_of(not_before: datetime, not_after: datetime, now: datetime) -> str:
    """EXPIRED once not-after is reached; RENEW SOON when less than a third of the certificate's whole life is left; otherwise OK."""
    remaining = (not_after - now).total_seconds()
    if remaining <= 0:
        return "EXPIRED"
    return "RENEW SOON" if remaining < (not_after - not_before).total_seconds() / 3 else "OK"


def certificate_row(identifier: str, what: str, path: Path | None, text: str | None, problem: str | None, now: datetime, *, used_by: list[str] | None = None,
         runner: Any = None) -> dict[str, Any]:
    row: dict[str, Any] = {"id": identifier, "what": what, "path": None if path is None else str(path), "subject": None, "sha256": None, "not_after": None, "days_left": None,
                           "state": "UNREADABLE", "note": problem}
    if used_by is not None:
        row["used_by"] = used_by
    if text is None:
        if problem == "not created yet":
            row["state"] = "NOT CREATED YET"
        else:
            row["note"] = f"{problem}: {path}. Nothing was skipped; inspect or replace that file."
        return row
    try:
        facts = certificate_facts(text, runner=runner)
    except MachineAuthorityError as exc:
        row["note"] = f"{str(exc)[:200]} ({path}). Nothing was skipped; inspect or replace that file."
        return row
    row.update(subject=facts.subject, sha256=facts.sha256, not_after=_iso(facts.not_after), days_left=int((facts.not_after - now).total_seconds() // 86_400),
               state=state_of(facts.not_before, facts.not_after, now), note=None)
    return row


def _add_staged(row: dict[str, Any], staged_pem: str | None, staged_problem: str | None, now: datetime, runner: Any) -> None:
    """An inference client's staged renewal is a property of its one row (never a second row): its expiry and fingerprint, and the plain state note."""
    if staged_pem is not None:
        try:
            facts = certificate_facts(staged_pem, runner=runner)
        except MachineAuthorityError:
            row["staged_problem"] = "a staged renewal file is there but could not be read"
            return
        row.update(staged_not_after=_iso(facts.not_after), staged_sha256=facts.sha256, staged_days_left=int((facts.not_after - now).total_seconds() // 86_400),
                   note=f"renewal staged, waiting for the model host (the staged certificate expires {_iso(facts.not_after)})")
    elif staged_problem is not None:
        row["staged_problem"] = f"{staged_problem}; the next renewal replaces it"


def _endpoint_ids(settings: Settings, address: str, port: int) -> list[str]:
    return [endpoint.endpoint_id for endpoint in settings.inference_endpoints
            if urlsplit(endpoint.url).hostname == address and (urlsplit(endpoint.url).port or 443) == port]


def _pins(settings: Settings, now: datetime, runner: Any) -> list[dict[str, Any]]:
    directory = Path(settings.database).parent / TRUST_DIRECTORY
    policy = settings.inference_network_policy
    rows: list[dict[str, Any]] = []
    for path in sorted(directory.glob("*.pem")) if directory.is_dir() else []:
        used = []
        for entry in () if policy is None else policy.tls:
            if path.stem in (entry.pin_sha256, entry.ca_pem_sha256):
                ids = _endpoint_ids(settings, entry.address, entry.port)
                used.append(f"{entry.address}:{entry.port}" + (f" ({', '.join(ids)})" if ids else ""))
        found = read_certificate_file(f"pin:{path.stem}", "", path)
        rows.append(certificate_row(f"pin:{path.stem}", "a certificate this controller trusts for a model server (a pin)", path, found.pem, found.problem, now, used_by=used, runner=runner))
    return rows


CLUSTER_PIN = "cluster-pin:"
_CLUSTER_ID = re.compile(r"^[a-z0-9-]{1,63}$")


def cluster_fix(cluster: str | None) -> str:
    """The steps that replace a cluster's pinned certificate, with the cluster's own id in the commands when it is a plain one."""
    if cluster is None or not _CLUSTER_ID.fullmatch(cluster):
        return ("pin the server's new certificate as a new configuration version with forgecommand certificates cluster-pin "
                "(forgecommand cluster show lists the clusters and their endpoints), then check it with forgecommand cluster check for that cluster")
    return (f"pin the server's new certificate as a new configuration version "
            f"(for example forgecommand certificates cluster-pin {cluster} --endpoint ADDRESS:PORT --pem FILE --plan, with the address and port from forgecommand cluster show --cluster-id {cluster}), "
            f"then check it (forgecommand cluster check --cluster-id {cluster})")


def _cluster_fix_sentence(identifier: str) -> str:
    """cluster_fix for a "cluster-pin:<cluster>:v<n>:<sha>" identifier, as a capitalised sentence."""
    text = cluster_fix(identifier[len(CLUSTER_PIN):].split(":", 1)[0])
    return f"{text[0].upper()}{text[1:]}."


class _ReadOnlyRows:
    """The one call ClusterStore makes of a database, over a read-only connection that can never migrate or write."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def query(self, sql: str, parameters: tuple = ()) -> list[Any]:
        from .database import read_only_connection
        with read_only_connection(self.path, expected_schema_version=None, verify_integrity=False) as connection:
            return list(connection.execute(sql, parameters))


def cluster_tls_facts(database: Any) -> list[dict[str, Any]]:
    """For each cluster, its latest configuration version, its plain (no ``tls``) endpoints, and each distinct pinned certificate with the endpoints that use it.
    ``database`` needs only ``query``; nothing is written.  A database that cannot be read raises."""
    from .kube_cluster import ClusterStore
    store = ClusterStore(database)
    found: list[dict[str, Any]] = []
    for cluster_id in store.ids():
        stored = store.current(cluster_id)
        config = stored.config
        label = lambda item: f"{item.name} ({item.address}:{item.port})"  # noqa: E731
        plain = [label(item) for item in config.endpoints if not item.tls]
        pins = [{"sha256": entry["sha256"], "pem": entry["pem"], "used_by": [label(item) for item in config.endpoints if item.tls and (item.trust_digest or "") == entry["sha256"]]}
                for entry in config.trust_material()]
        found.append({"cluster": cluster_id, "version": stored.version, "plain": plain, "pins": pins})
    return found


def _cluster_pins(settings: Settings, now: datetime, runner: Any) -> list[dict[str, Any]]:
    path = Path(settings.database).expanduser()
    if not path.is_file():
        return []
    try:
        facts = cluster_tls_facts(_ReadOnlyRows(path))
    except Exception as exc:  # noqa: BLE001 - an unreadable cluster list is named, never skipped
        if "no such table" in str(exc):
            return []
        return [{"id": f"{CLUSTER_PIN}unreadable", "what": "the clusters' pinned certificates", "path": None, "subject": None, "sha256": None, "not_after": None, "days_left": None,
                 "state": "UNREADABLE", "note": f"The cluster configurations could not be read ({type(exc).__name__}). Fix the database, then run certificates list again.", "used_by": []}]
    rows: list[dict[str, Any]] = []
    for cluster in facts:
        for pin in cluster["pins"]:
            what = f"the certificate pinned for cluster {cluster['cluster']} (configuration version {cluster['version']})"
            row = certificate_row(f"{CLUSTER_PIN}{cluster['cluster']}:v{cluster['version']}:{pin['sha256']}", what, None, pin["pem"], None, now, used_by=pin["used_by"], runner=runner)
            if row["state"] in {"RENEW SOON", "EXPIRED", "UNREADABLE"}:
                row["note"] = f"{row['note'] + ' ' if row['note'] else ''}To fix it: {cluster_fix(cluster["cluster"])}. It is not renewed or replaced from here."
            rows.append(row)
    return rows


def _replace_steps(rows: list[dict[str, Any]]) -> list[str]:
    """A next line for each pin that needs attention: the replace command for a pin, one cluster_fix line per cluster for cluster pins."""
    steps: list[str] = []
    clusters: list[str] = []
    for row in rows:
        if row["state"] not in {"RENEW SOON", "EXPIRED", "UNREADABLE"}:
            continue
        identifier = row["id"]
        if identifier == f"{CLUSTER_PIN}unreadable":
            steps.append("The cluster configurations could not be read: fix the database, then run forgecommand certificates list again.")
        elif identifier.startswith(CLUSTER_PIN):
            cluster = identifier[len(CLUSTER_PIN):].split(":", 1)[0]
            if cluster not in clusters:
                clusters.append(cluster)
                steps.append(_cluster_fix_sentence(identifier))
        elif identifier.startswith("pin:"):
            steps.append(f"Replace the pinned certificate {identifier} with: forgecommand certificates replace {identifier} --plan, with one of --fingerprint, --pem, --ca-pem or --discover --accept-first-use")
    return steps


def list_certificates(settings: Settings, *, now: datetime | None = None, runner: Any = None) -> dict[str, Any]:
    """Every stored certificate with its state.  Read-only: nothing is issued, renewed or created."""
    moment = now or datetime.now(UTC)
    authority = MachineAuthority(Path(settings.database).parent, runner=runner, clock=lambda: moment)
    rows = []
    for item in authority.stored_certificates():
        row = certificate_row(item.id, item.what, item.path, item.pem, item.problem, moment, runner=runner)
        _add_staged(row, item.staged_pem, item.staged_problem, moment, runner)
        rows.append(row)
    rows += _pins(settings, moment, runner)
    rows += _cluster_pins(settings, moment, runner)
    attention = [row["id"] for row in rows if row["state"] in {"RENEW SOON", "EXPIRED", "UNREADABLE"}]
    next_steps = [f"Renew a controller-issued certificate with: forgecommand certificates renew {row['id']} --plan" for row in rows
                  if row["state"] in {"RENEW SOON", "EXPIRED"} and row["id"].startswith(RENEWABLE) and "staged_not_after" not in row]
    next_steps += _replace_steps(rows)
    next_steps += [f"A renewal of {row['id']} is staged and waits for the model host to confirm it at its next report; check that its worker is reporting with: forgecommand machine show {row['id'].split(':', 1)[1]}"
                   for row in rows if "staged_not_after" in row]
    return {"as_of": _iso(moment), "certificates": rows, "needs_attention": attention, "next": next_steps}


# ------------------------------------------------------------------------------------------------ renewing
def _digest(identifier: str, fingerprint: str, not_after: str) -> str:
    body = json.dumps({"id": identifier, "fingerprint": fingerprint, "not_after": not_after}, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(body).hexdigest()


def _refuse_not_renewable(identifier: str) -> None:
    if identifier == "machine-ca":
        raise _no("CA_NOT_RENEWABLE", "The machine authority is not renewed from here.",
                  "Every enrolled machine and every model host trusts this one authority, so replacing it would make every one of them enroll again. It is not offered in this release, and it lasts 10 years.",
                  "leave it; if it is truly lost or compromised, revoke the machines and enroll them again as the machine commands describe.")
    if identifier.startswith("front:"):
        raise _no("FRONT_NOT_RENEWABLE", f"{identifier} is a model host's own certificate, and this controller only signs it when the model host's worker asks.",
                  "The worker on that host renews it over its report route while its grant is current, so a certificate signed from here would never reach the host.",
                  "check that the worker on that host is running and that its inference grant is current (forgecommand machine show), then run certificates list again.")
    if identifier.startswith(CLUSTER_PIN):
        raise _no("CLUSTER_PIN_NOT_RENEWABLE", f"{identifier[:120]} is a certificate pinned in a cluster's configuration, not one this controller issued.",
                  "A cluster's pin lives in that cluster's configuration version; it is changed by a new version, not renewed here.", _cluster_fix_sentence(identifier))
    if identifier.startswith("pin:"):
        raise _no("PIN_NOT_RENEWABLE", f"{identifier} is a certificate this controller trusts, not one it issued.",
                  "A pin is replaced from what the server now presents, after you have checked it; it cannot be renewed here.",
                  f"use: forgecommand certificates replace {identifier} --plan, with one of --fingerprint, --pem, --ca-pem or --discover --accept-first-use.")


def _current(settings: Settings, identifier: str, now: datetime, runner: Any) -> tuple[MachineAuthority, dict[str, Any]]:
    _refuse_not_renewable(identifier)
    if identifier != "listener" and not identifier.startswith("inference-client:"):
        raise _no("UNKNOWN", f"{identifier[:80]!r} is not a certificate this command knows.", "Only the listener and the inference clients are renewed here.",
                  "run: forgecommand certificates list, and use an id from its first column.")
    authority = MachineAuthority(Path(settings.database).parent, runner=runner, clock=lambda: now)
    for item in authority.stored_certificates():
        if item.id == identifier:
            return authority, certificate_row(item.id, item.what, item.path, item.pem, item.problem, now, runner=runner)
    if identifier == "listener":
        raise _no("NO_LISTENER_CERTIFICATE", "There is no worker listener certificate yet.",
                  "That is normal on a fresh install: the listener's certificate is only made the first time the worker listener starts, so there is nothing to renew.",
                  "start the worker listener once (it makes the certificate itself), then run: forgecommand certificates renew listener --plan.")
    raise _no("UNKNOWN", f"No certificate {identifier[:80]!r} is stored.", "There is nothing to renew; certificates are first issued when they are needed.", "run: forgecommand certificates list, and use an id from its first column.")


def plan_renewal(settings: Settings, identifier: str, *, now: datetime | None = None, runner: Any = None) -> dict[str, Any]:
    """The plan for renewing one controller-issued certificate.  Pure reads."""
    moment = now or datetime.now(UTC)
    authority, row = _current(settings, identifier, moment, runner)
    fingerprint, not_after = row["sha256"] or "unreadable", row["not_after"] or "unknown"
    if identifier == "listener":
        changes = "A new key and certificate are made for the same names, valid for 90 days. Workers verify the listener against this controller's authority, so they keep connecting without any change."
    else:
        machine = check_machine_id(identifier.split(":", 1)[1])
        waiting = authority.inference_client_staged_serial(machine)
        if waiting is not None:
            raise _no("RENEW_WAITING", f"A renewal is already waiting for the model host {machine} (serial {waiting}).",
                      "It becomes active when the model host's front confirms it at its next report; a second one would only replace it.",
                      f"check it with: forgecommand certificates list (the {identifier} row says renewal staged) and forgecommand machine show {machine} (is its worker reporting?).")
        changes = ("A new key and certificate are made for this model host, valid for 30 days, and are staged beside the current one; nothing is switched yet. They become active when the model "
                   "host's front confirms the new certificate at its next report (normally within a minute). Until then the current certificate keeps working and stays in use, and it "
                   "is not withdrawn: renewal does not revoke the old certificate, which stays accepted until the host confirms the new one.")
    return {"id": identifier, "what": row["what"], "current_sha256": fingerprint, "current_not_after": not_after, "state": row["state"], "what_changes": changes,
            "what_keeps_working": "The authority, enrolled machines, pins and every other certificate are not touched." + ("" if identifier == "listener" else " The certificate in use is not replaced by this step."),
            "digest": _digest(identifier, fingerprint, not_after)}


def _actor(args: argparse.Namespace, settings: Settings) -> str:
    """The recorded actor, the local principal that owns the state folder.  The command line has already put it in place of a
    typed --actor (the typed name goes in a separate audit entry); with nothing typed, it is looked up here."""
    if args.actor:
        return str(args.actor)
    from .intents import LOCAL_PRINCIPAL_PREFIX, ledger_actor, local_principal
    state_dir = Path(settings.database).parent
    principal = local_principal(state_dir).principal_id if state_dir.exists() else f"{LOCAL_PRINCIPAL_PREFIX}{os.geteuid()}"
    return ledger_actor(principal)


def _check_inputs(digest: str, actor: str) -> None:
    if not DIGEST.fullmatch(digest or ""):
        raise _no("DIGEST", "--confirm needs the 64-character digest that --plan printed.", "It binds the change to the certificate you read about.", "run the same command with --plan and copy the digest.")
    if not ACTOR.fullmatch(actor or ""):
        raise _no("ACTOR", "--actor needs a short name for the history (letters, digits and . _ @ -).", "Every change is recorded with who made it.", "add, for example, --actor your-name.")


class _Record:
    """The audit record of one confirm: written as ``pending`` before anything changes, then rewritten whole (atomically) as ``completed`` or ``failed``."""

    def __init__(self, settings: Settings, moment: datetime, digest: str, fields: dict[str, Any]) -> None:
        self.parent = Path(settings.runtime_dir) / RECORD_DIRECTORY
        self.moment = moment
        self.directory = self.parent / "(not made yet)"          # certificate-change_YYYY-MM-DD_HH-MM-SS, made exclusively by start() (FC-NOFILE N1); the digest is inside record.json
        self.path = self.directory / "record.json"
        self.fields = {**fields, "at": _iso(moment), "plan_digest": digest, "status": "pending"}

    def start(self) -> None:
        try:
            mc.make_private_directory(self.parent)
            self.directory = create_person_path(self.parent, "certificate-change", self.moment.astimezone(), folder=True)     # exclusive: another confirm's record is never reused
            self.path = self.directory / "record.json"
            os.chmod(self.directory, 0o700)
            self._write()
        except (OSError, mc.ModelChangeRefusal, FileNameError) as exc:
            raise mc.refuse(f"{CODE}_RECORD", f"The audit record could not be written ({type(exc).__name__}), so nothing was changed.", "Every change is recorded before it is made.",
                            f"make the folder {self.parent} writable, then run this again.") from None

    def _write(self) -> None:
        temporary = self.directory / ".record.json.tmp"
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        try:
            os.write(descriptor, (json.dumps(self.fields, indent=2, sort_keys=True) + "\n").encode("utf-8"))
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.replace(temporary, self.path)
        directory = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    def finish(self, status: str, **more: Any) -> None:
        self.fields.update(status=status, **more)
        self._write()

    def fail(self, error: str) -> None:
        with contextlib.suppress(OSError):
            self.finish("failed", error=error[:300])


def confirm_renewal(settings: Settings, identifier: str, digest: str, *, actor: str, now: datetime | None = None, runner: Any = None) -> dict[str, Any]:
    """Recompute the plan; renew only when its digest is the one given, checked again once the authority lock is held; the audit record exists (pending) before anything is renewed."""
    moment = now or datetime.now(UTC)
    _check_inputs(digest, actor)
    stale = ("PLAN_STALE", "That digest is not this renewal's digest.", "The certificate changed since the plan was made, or the digest is for another certificate.",
             f"make a new plan with: forgecommand certificates renew {identifier} --plan, and read it again.")
    plan = plan_renewal(settings, identifier, now=moment, runner=runner)
    if digest != plan["digest"]:
        raise _no(*stale)

    def still_the_plan() -> None:          # runs with the authority lock held
        if plan_renewal(settings, identifier, now=moment, runner=runner)["digest"] != digest:
            raise _no(*stale)
    record = _Record(settings, moment, digest, {"action": "certificates renew", "actor": actor, "id": identifier, "old_sha256": plan["current_sha256"], "new_sha256": None})
    record.start()
    authority = MachineAuthority(Path(settings.database).parent, runner=runner, clock=lambda: moment)
    staged: StagedInferenceClient | None = None
    try:
        if identifier == "listener":
            authority.renew_listener(under_lock=still_the_plan)
            _authority, after = _current(settings, identifier, moment, runner)
            if after["sha256"] is None or after["sha256"] == plan["current_sha256"]:
                raise _no("RENEW_CHECK", "The renewed certificate could not be confirmed.", "The stored file did not change or could not be read back.", "run: forgecommand certificates list, then plan again.")
            new_sha, new_not_after = after["sha256"], after["not_after"]
        else:
            staged = authority.renew_inference_client(check_machine_id(identifier.split(":", 1)[1]), under_lock=still_the_plan)
            if staged.sha256 == plan["current_sha256"]:
                raise _no("RENEW_CHECK", "The staged certificate could not be confirmed.", "It is the same certificate as the one in use.", "run: forgecommand certificates list, then plan again.")
            new_sha, new_not_after = staged.sha256, _iso(staged.not_after)
    except MachineAuthorityError as exc:
        record.fail(f"renew failed: {exc}")
        raise _no("RENEW_FAILED", "The certificate could not be renewed.", str(exc)[:300], "fix what it names, then plan again.") from None
    except BaseException as exc:
        record.fail(f"{type(exc).__name__}: {exc}")
        raise
    try:
        if staged is None:
            record.finish("completed", new_sha256=new_sha)
        else:
            record.finish("completed", new_sha256=new_sha, staged=True, staged_sha256=new_sha, staged_serial=staged.serial)
    except OSError as exc:
        raise mc.refuse(f"{CODE}_RECORD", f"{identifier} was {'renewed' if staged is None else 'staged'} (new sha256 {new_sha}) but the audit record could not be completed ({type(exc).__name__}).",
                        "Every change is meant to be recorded.", f"the record {record.path} still says pending; write down the actor, time and fingerprint above.") from None
    if staged is None:
        return {"status": "RENEWED", "id": identifier, "old_sha256": plan["current_sha256"], "new_sha256": new_sha, "not_after": new_not_after, "record": str(record.path)}
    machine = staged.machine_id
    return {"status": "STAGED", "id": identifier, "old_sha256": plan["current_sha256"], "new_sha256": new_sha, "staged_serial": staged.serial, "staged_sha256": new_sha, "not_after": new_not_after,
            "record": str(record.path),
            "note": (f"The new certificate for the model host {machine} (serial {staged.serial}, fingerprint {new_sha}) is staged, not yet in use. It becomes active when the model host's front "
                     "confirms it at its next report, normally within a minute; until then the certificate now in use keeps working. Renewal does not withdraw the old certificate: it stays "
                     f"accepted until the host confirms the new one. Check progress with: forgecommand certificates list (the row says renewal staged until then) and forgecommand machine show {machine}.")}


# ------------------------------------------------------------------------------------------------ replacing a pin (h05f2)
def _refuse_not_a_pin(identifier: str) -> None:
    if identifier == "listener" or identifier.startswith("inference-client:"):
        raise _no("NOT_A_PIN", f"{identifier} is a certificate this controller issued, not a pin.", "Only a certificate this controller trusts for a server it does not run can be replaced from what the server presents.",
                  f"renew it instead: forgecommand certificates renew {identifier} --plan.")
    if identifier.startswith(CLUSTER_PIN):
        raise _no("NOT_A_PIN", f"{identifier[:120]} is a certificate pinned in a cluster's configuration, not a model server's pin.",
                  "A cluster's pin is changed by a new configuration version, not replaced here.", _cluster_fix_sentence(identifier))
    if not identifier.startswith("pin:"):
        raise _no("NOT_A_PIN", f"{identifier[:80]!r} is not a pin.", "replace works on the certificates this controller trusts for a model server (ids that start with pin:).",
                  "run: forgecommand certificates list, and use an id that starts with pin:.")


def _kind(entry: dict[str, Any]) -> str:
    return "authority" if "ca_pem_sha256" in entry else "leaf"


def plan_replacement(settings: Settings, identifier: str, request: se.PinRequest | None, *, now: datetime | None = None) -> dict[str, Any]:
    """The plan for replacing one pin.  Connects to the server (verification off for the first look, then on against the new anchor only); writes nothing."""
    moment = now or datetime.now(UTC)
    _refuse_not_a_pin(identifier)
    old = identifier[4:]
    trust_file = Path(settings.database).parent / TRUST_DIRECTORY / f"{old}.pem"
    if not DIGEST.fullmatch(old) or not trust_file.is_file() or trust_file.is_symlink():
        raise _no("UNKNOWN", f"No pin {identifier[:90]!r} is stored.", "There is nothing to replace.", "run: forgecommand certificates list, and use an id that starts with pin:.")
    if request is None:
        raise _no("ANCHOR", "replace needs to know what to trust in place of the old certificate.", "A certificate the server shows is never trusted on its word alone.",
                  f"give exactly one of {se.ANCHOR_FLAGS}.")
    path = mc.controller_config_path(settings)
    before, body, _status = mc.read_config(path)
    policy = body.get("inference_network_policy")
    tls = list(policy.get("tls", [])) if isinstance(policy, dict) and isinstance(policy.get("tls"), list) else []
    used = [index for index, entry in enumerate(tls) if isinstance(entry, dict) and old in (entry.get("pin_sha256"), entry.get("ca_pem_sha256"))]
    if not used:
        raise _no("PIN_UNUSED", f"No TLS entry in config/controller.json uses {identifier}.", "A replacement is written into the entries that use the old pin, and there are none.",
                  "add the server with: forgecommand setup endpoint add (with an anchor flag), or leave this file alone.")
    wanted = "authority" if request.kind == "ca-pem" else "leaf"
    for index in used:
        if _kind(tls[index]) != wanted:
            raise _no("PIN_KIND", f"{identifier} is {'an authority' if _kind(tls[index]) == 'authority' else 'a server certificate'} pin, and the anchor you gave is {'an authority' if wanted == 'authority' else 'a server certificate'}.",
                      "Changing what kind of thing is trusted is a bigger change than replacing a certificate, so it is not done here.",
                      "use --ca-pem for an authority pin, and --fingerprint, --pem or --discover for a server certificate pin.")
    found: se.Pin | None = None
    rewritten = [dict(entry) if isinstance(entry, dict) else entry for entry in tls]
    for index in used:
        entry = tls[index]
        pin = se.inspect_presented(str(entry["address"]), int(entry["port"]), request, moment)
        if found is not None and pin.anchor_sha != found.anchor_sha:
            raise _no("PIN_SPLIT", "The entries that use this pin do not present the same certificate.", "One replacement is written for all of them, so they must agree.", "replace them one at a time by giving each its own anchor, or fix the servers first.")
        found = pin
        new_entry = {key: value for key, value in entry.items() if key not in ("pin_sha256", "ca_pem_sha256")}
        new_entry["ca_pem_sha256" if pin.mode == "authority" else "pin_sha256"] = pin.anchor_sha
        rewritten[index] = new_entry
    assert found is not None
    if found.anchor_sha == old:
        raise _no("SAME", "The server presents the certificate that is already pinned.", "There is nothing to replace.", "if the server's certificate should have changed, check the server; otherwise leave this alone.")
    new_policy = {**policy, "tls": rewritten}
    for index in used:
        verified = se.verify_staged_pin(settings, new_policy, str(rewritten[index]["address"]), int(rewritten[index]["port"]), found, moment)
        found = verified
    new_body = json.loads(before.decode("utf-8"))
    new_body["inference_network_policy"] = new_policy
    after = mc.render_config(new_body)
    try:
        Settings.from_body(Path(settings.root), json.loads(after.decode("utf-8")))
    except ConductorError as exc:
        raise _no("INVALID", "The configuration this would write does not load.", str(exc)[:400], "nothing is wrong with your file yet; report this message.") from None
    old_der = pem_to_der(trust_file.read_text(encoding="ascii"))
    old_facts = {key: value for key, value in se.describe_certificate(old_der).items() if not key.startswith("_")}
    entries = [{"address": tls[index]["address"], "port": tls[index]["port"], "endpoints": _endpoint_ids(settings, str(tls[index]["address"]), int(tls[index]["port"])),
                "before": {key: tls[index][key] for key in ("pin_sha256", "ca_pem_sha256") if key in tls[index]}, "after": {key: rewritten[index][key] for key in ("pin_sha256", "ca_pem_sha256") if key in rewritten[index]}}
               for index in used]
    inputs = {"id": identifier, "old": old, "new_anchor": found.anchor_sha, "new_leaf": found.leaf_sha if found.mode == "leaf" else None, "mode": found.mode}
    digest = hashlib.sha256(json.dumps({"before_sha256": hashlib.sha256(before).hexdigest(), "after_sha256": hashlib.sha256(after).hexdigest(), "inputs": inputs},
                                       sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
    return {"id": identifier, "old_certificate": {**old_facts, "sha256": old}, "new_certificate": se.pin_summary(found), "entries_rewritten": entries,
            "what_changes": "The new certificate's trust file is added and the entries above are rewritten to trust it instead. The old trust file is kept, so this can be undone by hand from the backup.",
            "inputs": inputs, "digest": digest, "_pin": found, "_before": before, "_after": after, "_before_sha256": hashlib.sha256(before).hexdigest()}


def public(plan: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in plan.items() if not key.startswith("_")}


def _stale_replacement(identifier: str) -> mc.ModelChangeRefusal:
    return _no("PLAN_STALE", "That digest is not this replacement's digest.", "The configuration, the stored pin or the certificate the server presents is not what the plan described, or the digest is for another change.",
               f"make a new plan with: forgecommand certificates replace {identifier} --plan, and read it again (check the fingerprint on the server's console).")


def confirm_replacement(settings: Settings, identifier: str, request: se.PinRequest | None, digest: str, *, actor: str, now: datetime | None = None, runner: Any = None) -> dict[str, Any]:
    """Recompute the plan; replace only when its digest is the one given, checked again under the authority lock; audited as pending, then completed or failed."""
    moment = now or datetime.now(UTC)
    _check_inputs(digest, actor)
    if plan_replacement(settings, identifier, request, now=moment)["digest"] != digest:
        raise _stale_replacement(identifier)
    return _replace_locked(settings, identifier, digest, actor, moment, runner, lambda: plan_replacement(settings, identifier, request, now=moment))


def confirm_prepared_replacement(settings: Settings, identifier: str, plan: dict[str, Any], *, actor: str, now: datetime | None = None, runner: Any = None) -> dict[str, Any]:
    """Replace from a plan already made (``plan_replacement``, which read the server), with NO network read: under the authority lock only local state is checked again, namely that
    ``config/controller.json`` is byte for byte what the plan read and that the old trust file is still there.  Anything else is the plan's own stale words."""
    moment = now or datetime.now(UTC)
    digest = str(plan.get("digest", ""))
    _check_inputs(digest, actor)
    if plan.get("id") != identifier or "_after" not in plan or "_pin" not in plan or "_before_sha256" not in plan:
        raise _stale_replacement(identifier)

    def local_check() -> dict[str, Any]:         # runs with the authority lock held; reads files only
        trust_file = Path(settings.database).parent / TRUST_DIRECTORY / f"{identifier[4:]}.pem"
        if not trust_file.is_file() or trust_file.is_symlink():
            raise _stale_replacement(identifier)
        try:
            current, _body, _status = mc.read_config(mc.controller_config_path(settings))
        except (OSError, ConductorError):
            raise _stale_replacement(identifier) from None
        if hashlib.sha256(current).hexdigest() != plan["_before_sha256"]:
            raise _stale_replacement(identifier)
        return plan
    return _replace_locked(settings, identifier, digest, actor, moment, runner, local_check)


def _replace_locked(settings: Settings, identifier: str, digest: str, actor: str, moment: datetime, runner: Any, replan: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    """The audited write, verify and put-back of one pin replacement; ``replan`` is called with the authority lock held and returns the plan to apply (its digest must be ``digest``)."""
    authority = MachineAuthority(Path(settings.database).parent, runner=runner, clock=lambda: moment)
    record = _Record(settings, moment, digest, {"action": "certificates replace", "actor": actor, "id": identifier, "old_sha256": identifier[4:], "new_sha256": None, "entries": None})
    record.start()
    created: Path | None = None
    path = mc.controller_config_path(settings)
    current: bytes | None = None
    status: Any = None
    try:
        with authority.exclusive():
            plan = replan()
            if plan["digest"] != digest:
                raise _stale_replacement(identifier)
            current, _body, status = mc.read_config(path)
            backup = record.directory / "controller.json.before"
            mc.write_new_file(backup, current)
            record.finish("pending", backup=str(backup), new_sha256=plan["inputs"]["new_anchor"], entries=[f"{item['address']}:{item['port']}" for item in plan["entries_rewritten"]])
            created = se.install_pin(settings, plan)
            mc.replace_config(path, plan["_after"], status)
            reloaded = Settings.from_root(Path(settings.root)).inference_network_policy
            new, old = plan["inputs"]["new_anchor"], identifier[4:]
            wanted = {(item["address"], item["port"]) for item in plan["entries_rewritten"]}
            anchors = [{entry.pin_sha256, entry.ca_pem_sha256} for entry in (() if reloaded is None else reloaded.tls) if (entry.address, entry.port) in wanted]
            if len(anchors) != len(wanted) or any(new not in each or old in each for each in anchors):
                raise _no("WRITE_CHECK", "The written configuration does not trust the new certificate for every entry.", "The change is not what the plan described.", f"the backup is {backup}.")
    except BaseException as exc:
        if current is not None:
            with contextlib.suppress(BaseException):
                mc.replace_config(path, current, status)
        if created is not None:
            with contextlib.suppress(OSError):
                created.unlink()
        record.fail(f"{type(exc).__name__}: {exc}")
        if isinstance(exc, (ConductorError, OSError)) and not isinstance(exc, mc.ModelChangeRefusal):
            raise _no("REPLACE_FAILED", "The pin could not be replaced.", f"{type(exc).__name__}: {str(exc)[:300]}", f"the configuration was put back; see {record.path}.") from None
        raise
    try:
        record.finish("completed")
    except OSError as exc:
        raise mc.refuse(f"{CODE}_RECORD", f"{identifier} was replaced (new sha256 {plan['inputs']['new_anchor']}) but the audit record could not be completed ({type(exc).__name__}).",
                        "Every change is meant to be recorded.", f"the record {record.path} still says pending; write down the actor, time and fingerprint above.") from None
    return {"status": "REPLACED", "id": identifier, "old_sha256": identifier[4:], "new_sha256": plan["inputs"]["new_anchor"], "entries_rewritten": plan["entries_rewritten"],
            "old_trust_file_kept": str(Path(settings.database).parent / TRUST_DIRECTORY / f"{identifier[4:]}.pem"), "backup": str(record.directory / "controller.json.before"), "record": str(record.path)}


# ------------------------------------------------------------------------------------------------ pinning a cluster's model server (plan, then confirm)
CLUSTER_PIN_ANCHORS = "exactly one of --pem FILE (the server's certificate), --ca-pem FILE (the authority that signed it) or --discover --accept-first-use"


def _cluster_pin_endpoint(value: str | None) -> tuple[str, int]:
    address, _, port = (value or "").rpartition(":")
    if not address or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise _no("ENDPOINT", f"--endpoint {str(value)[:80]!r} is not an ADDRESS:PORT.", "The endpoint is found in the cluster's configuration by its address and port.",
                  "give it as in the cluster's configuration, for example --endpoint 10.0.0.5:8443 (forgecommand cluster show lists the clusters and their endpoints).")
    return address.strip("[]"), int(port)


def _cluster_pin_tls(request: se.PinRequest | None, address: str, port: int, now: datetime) -> tuple[dict[str, str], str]:
    """The ``tls`` block this request asks for, and its kind (leaf or authority).  --pem and --ca-pem read the named file only: the controller may not be able to reach a server that
    lives inside the cluster's network.  --discover connects once to the address (verification off, nothing sent) and is refused in plain words when it cannot reach it."""
    if request is None or request.kind not in {"pem", "ca-pem", "discover"}:
        raise _no("ANCHOR", "cluster-pin needs to know what to trust for this model server.", "A certificate is never trusted on the server's word alone.", f"give {CLUSTER_PIN_ANCHORS}.")
    if request.kind == "discover":
        der = se.inspect_presented(address, port, request, now).leaf_der
        kind = "leaf"
    else:
        der = se._read_certificate_file(request.value or "", "--pem" if request.kind == "pem" else "--ca-pem")
        kind = "authority" if request.kind == "ca-pem" else "leaf"
    digest = hashlib.sha256(der).hexdigest()
    return {"ca_pem_sha256" if kind == "authority" else "pin_sha256": digest, "certificate_pem": ssl.DER_cert_to_PEM_cert(der)}, kind


def _cluster_pin_store(settings: Settings, cluster_id: str) -> Any:
    from .kube_cluster import ClusterStore
    path = Path(settings.database).expanduser()
    if not _CLUSTER_ID.fullmatch(cluster_id or "") or not path.is_file():
        raise _no("UNKNOWN_CLUSTER", f"No cluster {str(cluster_id)[:60]!r} is added.", "A pin is part of a cluster's configuration, so the cluster has to exist first.", "run: forgecommand cluster show, and use an id it lists.")
    store = ClusterStore(_ReadOnlyRows(path))  # type: ignore[arg-type]  # only .query is used, as in cluster_tls_facts
    try:
        return store.current(cluster_id)
    except ConductorError:
        raise _no("UNKNOWN_CLUSTER", f"No cluster {cluster_id!r} is added.", "A pin is part of a cluster's configuration, so the cluster has to exist first.", "run: forgecommand cluster show, and use an id it lists.") from None


def plan_cluster_pin(settings: Settings, cluster_id: str, endpoint: str | None, request: se.PinRequest | None, *, now: datetime | None = None) -> dict[str, Any]:
    """The plan for pinning (or re-pinning) one model-server endpoint of a cluster: a new configuration version that differs only in that endpoint's ``tls`` (and in
    ``insecure_network``, which becomes false when every endpoint then has tls).  Validated by the cluster configuration's own checks; writes nothing."""
    from .kube_config import parse_config
    moment = now or datetime.now(UTC)
    address, port = _cluster_pin_endpoint(endpoint)
    stored = _cluster_pin_store(settings, cluster_id)
    body = json.loads(json.dumps(stored.config.body))
    entries = [item for item in body["model_endpoints"] if item["address"] == address and int(item["port"]) == port]
    if not entries:
        listed = ", ".join(f"{item.address}:{item.port}" for item in stored.config.endpoints) or "none"
        raise _no("ENDPOINT_NOT_FOUND", f"Cluster {cluster_id} has no model endpoint at {address}:{port} (version {stored.version} has: {listed}).",
                  "A pin is added to an endpoint the cluster's configuration already declares; this command does not add or move endpoints.",
                  f"use one of those addresses, or add the endpoint first with forgecommand cluster change --cluster-id {cluster_id}.")
    tls, kind = _cluster_pin_tls(request, address, port, moment)
    entry = entries[0]
    old_tls = entry.get("tls")
    old_digest = None if not old_tls else (old_tls.get("pin_sha256") or old_tls.get("ca_pem_sha256"))
    entry["tls"] = tls
    new_digest = tls.get("pin_sha256") or tls["ca_pem_sha256"]
    flips = all(item.get("tls") for item in body["model_endpoints"]) and body.get("insecure_network", True) is not False
    if flips:
        body["insecure_network"] = False
    if old_digest == new_digest:
        raise _no("SAME", f"{address}:{port} in cluster {cluster_id} already trusts that certificate.", "There is nothing to change.", "if the server's certificate should have changed, check the server; otherwise leave this alone.")
    from .kube_config import ClusterConfigError
    try:
        config = parse_config(body, submitted=True)
    except ClusterConfigError as exc:
        raise _no("INVALID", f"The configuration this would create does not pass the cluster checks ({str(exc)[:400]}).", "Only a certificate a pod can verify for that address is accepted.",
                  "give the certificate the server presents for that address (not expired, naming the address for a server certificate), then plan again.") from None
    inputs = {"cluster": cluster_id, "version": stored.version, "config_digest": stored.digest, "endpoint": f"{address}:{port}", "tls": tls, "insecure_network_false": flips}
    digest = hashlib.sha256(json.dumps(inputs, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
    return {"cluster": cluster_id, "current_version": stored.version, "new_version": stored.version + 1, "endpoint": f"{address}:{port}", "endpoint_name": entry["name"],
            "old_digest": old_digest, "new_digest": new_digest, "trusts": "this one certificate (a pin)" if kind == "leaf" else "this authority (certificates it signs for the address pass)",
            "insecure_network_becomes_false": flips,
            "what_changes": (f"A new configuration version {stored.version + 1} of cluster {cluster_id} is created. It differs from version {stored.version} only in the tls of the endpoint at "
                             f"{address}:{port}" + (", and insecure_network becomes false because every endpoint now has tls." if flips else ".")),
            "reminder": "The cluster gets no new steps until the new version has been checked and passes its test job: run forgecommand cluster check after confirming. Steps already running keep running.",
            "digest": digest, "_config_text": json.dumps(config.body, sort_keys=True), "_inputs": inputs}


def confirm_cluster_pin(settings: Settings, cluster_id: str, endpoint: str | None, request: se.PinRequest | None, digest: str, *, actor: str, reason: str,
                        controller: Any, now: datetime | None = None, recorded_by: str | None = None) -> dict[str, Any]:
    """Plan again from the stored version; create the new version (through the same ``cluster_change`` the ``cluster change`` command uses) only when the digest is the one given."""
    _check_inputs(digest, actor)
    if not (reason or "").strip():
        raise _no("REASON", "--reason needs a few words.", "Every configuration version is kept with why it was made.", "add, for example, --reason \"rotated the model server certificate\".")
    plan = plan_cluster_pin(settings, cluster_id, endpoint, request, now=now)
    if plan["digest"] != digest:
        raise _no("PLAN_STALE", "That digest is not this change's digest.", "The cluster has a newer configuration version, the endpoint or the certificate is not what the plan described, or the digest is for another change.",
                  f"make a new plan with --plan and read it again (the cluster's current version is {plan['current_version']}).")
    if controller.clusters.current(cluster_id).version != plan["current_version"]:
        raise _no("PLAN_STALE", "The cluster's configuration changed while this was being confirmed.", "A pin is only added to the version the plan described.", "make a new plan with --plan.")
    try:
        # ``recorded_by`` is the checked local principal (what `cluster change` records); the --actor name is kept in the reason.
        why = reason.strip()[:300] if recorded_by is None else f"{reason.strip()[:240]} (named by {actor[:50]})"
        changed = controller.cluster_change(cluster_id, plan["_config_text"], actor=recorded_by or actor, reason=why)
    except ConductorError as exc:
        raise _no("CHANGE_REFUSED", f"The new version was not created ({str(exc)[:300]}).", "The cluster refused it.", "read the message, then plan again.") from None
    return {"status": "CHANGED", "cluster": cluster_id, "version": changed["version"], "was_version": plan["current_version"], "endpoint": plan["endpoint"], "old_digest": plan["old_digest"],
            "new_digest": plan["new_digest"], "insecure_network_false": plan["insecure_network_becomes_false"], "next": [f"forgecommand cluster check --cluster-id {cluster_id}"],
            "words": "The cluster takes no new steps until this version has been checked and has passed its test job again. Steps already running keep running."}


# ------------------------------------------------------------------------------------------------ command line
def add_parser(sub: Any) -> None:
    certificates = sub.add_parser("certificates", help="list the certificates this controller holds or trusts, renew the ones it issued and replace a pinned one (plan, then confirm)",
                                  description="`list` shows every certificate with its expiry and state (read-only). `renew ID --plan` shows what would change; run it again with "
                                              "--confirm DIGEST --actor NAME to renew. `replace pin:SHA --plan` does the same for a pinned model server's certificate. "
                                              "Example: forgecommand certificates renew listener --plan")
    certificates_sub = certificates.add_subparsers(dest="certificates_command", required=True)
    certificates_sub.add_parser("list", help="every certificate, its expiry and state (OK, RENEW SOON, EXPIRED, UNREADABLE); changes nothing")
    renew = certificates_sub.add_parser("renew", help="renew the worker listener's certificate or an inference client certificate")
    renew.add_argument("certificate_id", metavar="ID", help="an id from `certificates list`: listener, or inference-client:<machine id>")
    mode = renew.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", action="store_true", help="show what would change and the digest; changes nothing")
    mode.add_argument("--confirm", metavar="DIGEST", help="renew, if the certificate is still the one the plan described")
    renew.add_argument("--actor", help="a label only, kept in the audit trail; the record names the operating-system account that owns the state folder")
    replace = certificates_sub.add_parser("replace", help="replace a pinned model server certificate with the one the server presents now (the same anchors as `setup endpoint add`)")
    replace.add_argument("certificate_id", metavar="ID", help="a pin:<sha256> id from `certificates list`")
    anchor = replace.add_mutually_exclusive_group()
    anchor.add_argument("--fingerprint", metavar="SHA256", help="the sha256 fingerprint of the server's new certificate (64 hex characters), read on the server's own console")
    anchor.add_argument("--pem", metavar="FILE", help="a file with the server's new certificate (PEM), copied from the server")
    anchor.add_argument("--ca-pem", metavar="FILE", help="for an authority pin: a file with the certificate authority (PEM) that signs the server's certificate")
    anchor.add_argument("--discover", action="store_true", help="trust the first certificate the server shows (UNVERIFIED; needs --accept-first-use). Prefer --fingerprint")
    replace.add_argument("--accept-first-use", action="store_true", help="with --discover: you accept that the certificate is unverified and you will check its fingerprint on the server's console before confirming")
    rmode = replace.add_mutually_exclusive_group(required=True)
    rmode.add_argument("--plan", action="store_true", help="show the old and new certificate, the entries that change and the digest; changes nothing")
    rmode.add_argument("--confirm", metavar="DIGEST", help="replace, if the configuration and the server's certificate are still what the plan described")
    replace.add_argument("--actor", help="a label only, kept in the audit trail; the record names the operating-system account that owns the state folder")
    pin = certificates_sub.add_parser("cluster-pin", help="add or rotate the certificate pin of a cluster's model server (a new configuration version; plan, then confirm)",
                                      description="Pins the certificate of one in-cluster model server without editing the cluster's configuration by hand. `cluster-pin CLUSTER_ID --endpoint ADDRESS:PORT "
                                                  "--pem FILE --plan` shows the cluster, its current version, the old and new certificate and a digest; run it again with --confirm DIGEST --actor NAME "
                                                  "--reason TEXT to create the new configuration version, then run `cluster check`. Exactly one of --pem (the server's certificate), --ca-pem (the "
                                                  "authority that signed it) or --discover --accept-first-use (read the first certificate the server shows; needs this machine to reach the address).")
    pin.add_argument("cluster_id", metavar="CLUSTER_ID", help="the cluster's ID (forgecommand cluster show lists them)")
    pin.add_argument("--endpoint", required=True, metavar="ADDRESS:PORT", help="the model server's address and port, as in the cluster's configuration")
    pin.add_argument("--pem", metavar="FILE", help="a file with the server's certificate (PEM): that one certificate is pinned")
    pin.add_argument("--ca-pem", metavar="FILE", help="a file with the certificate authority (PEM) that signs the server's certificate: only that authority is trusted")
    pin.add_argument("--discover", action="store_true", help="pin the first certificate the server shows (UNVERIFIED; needs --accept-first-use and a route from here to the address)")
    pin.add_argument("--accept-first-use", action="store_true", help="with --discover: you accept that the certificate is unverified and will check its fingerprint on the server's console")
    pmode = pin.add_mutually_exclusive_group(required=True)
    pmode.add_argument("--plan", action="store_true", help="show the change and the digest; changes nothing")
    pmode.add_argument("--confirm", metavar="DIGEST", help="create the new configuration version, if the cluster and the certificate are still what the plan described")
    pin.add_argument("--actor", help="a label only, kept in the audit trail; the record names the operating-system account that owns the state folder")
    pin.add_argument("--reason", help="why, in a few words (required with --confirm; kept with the version)")


def _anchor_flags(request: se.PinRequest | None) -> str:
    if request is None:
        return ""
    return {"fingerprint": f" --fingerprint {request.value}", "pem": f" --pem {request.value}", "ca-pem": f" --ca-pem {request.value}", "discover": " --discover --accept-first-use"}[request.kind]


def run(args: argparse.Namespace, *, root: Path, refuse: Callable[[str, object], int], clock: Callable[[], datetime] | None = None) -> int:
    """``root`` is the resolved controller root and ``refuse`` the command line's own refusal writer (both come from ``cli``, which dispatches here)."""
    from . import cli
    now = clock() if clock else None
    try:
        settings = Settings.from_root(root)
        if args.certificates_command == "list":
            cli.emit(list_certificates(settings, now=now))
            return cli.EXIT_OK
        if args.certificates_command == "cluster-pin":
            request = se.pin_request(None, args.pem, args.ca_pem, args.discover, args.accept_first_use)
            command = f"forgecommand --root {root} certificates cluster-pin {args.cluster_id} --endpoint {args.endpoint}{_anchor_flags(request)}"
            if args.confirm is None:
                plan = plan_cluster_pin(settings, args.cluster_id, args.endpoint, request, now=now)
                cli.emit({"status": "PLAN", **public(plan), "next": [f"Nothing was changed. To create the new version run: {command} --confirm {plan['digest']} --reason \"WHY\""]})
                return cli.EXIT_CONFIRMATION_REQUIRED
            from .intents import IntentAuthenticationError, local_principal
            _, Controller, *_rest = cli._runtime_components()  # type: ignore[misc]
            controller = Controller.from_root(root)  # type: ignore[attr-defined]
            try:          # the same authority as `cluster change`: only the workstation user who owns the state directory (an administrator)
                principal = local_principal(Path(controller.settings.database).parent)
            except IntentAuthenticationError:
                raise _no("NOT_ADMINISTRATOR", "Only the user who owns this controller's state can change a cluster's configuration.",
                          "A pin decides which server the cluster's steps trust, so it is an administrator's change, like cluster change.",
                          "run this command as that user.") from None
            cli.emit(confirm_cluster_pin(settings, args.cluster_id, args.endpoint, request, args.confirm.strip().lower(), actor=_actor(args, settings), reason=args.reason or "",
                                         controller=controller, now=now, recorded_by=principal.principal_id))
            return cli.EXIT_OK
        identifier = args.certificate_id
        if args.certificates_command == "replace":
            request = se.pin_request(args.fingerprint, args.pem, args.ca_pem, args.discover, args.accept_first_use)
            command = f"forgecommand --root {root} certificates replace {identifier}{_anchor_flags(request)}"
            if args.confirm is None:
                plan = plan_replacement(settings, identifier, request, now=now)
                cli.emit({"status": "PLAN", **public(plan), "next": [f"Nothing was changed. To replace run: {command} --confirm {plan['digest']}"]})
                return cli.EXIT_CONFIRMATION_REQUIRED
            cli.emit(confirm_replacement(settings, identifier, request, args.confirm.strip().lower(), actor=_actor(args, settings), now=now))
            return cli.EXIT_OK
        if args.confirm is None:
            plan = plan_renewal(settings, identifier, now=now)
            command = f"forgecommand --root {root} certificates renew {identifier}"
            cli.emit({"status": "PLAN", **plan, "next": [f"Nothing was changed. To renew run: {command} --confirm {plan['digest']}"]})
            return cli.EXIT_CONFIRMATION_REQUIRED
        cli.emit(confirm_renewal(settings, identifier, args.confirm.strip().lower(), actor=_actor(args, settings), now=now))
        return cli.EXIT_OK
    except mc.ModelChangeRefusal as exc:
        return refuse(exc.code, str(exc))
