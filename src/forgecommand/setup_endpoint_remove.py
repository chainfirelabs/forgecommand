"""``forgecommand setup endpoint remove ENDPOINT_ID`` (FC-47 slices e2, e3): retire a model server entry without editing ``controller.json`` by hand.

* Retiring MARKS the entry ``"retired": true`` and changes nothing else; the entry is not deleted.  Stored records (qualification, holds, reviews, Fleet versions) keep
  naming the id and it still resolves to what it was; every reader that picks a server (``Settings.inference_endpoints``) skips it, and the id cannot be added again.
  There is no command to bring a retired server back in this release (a follow-up); until then it is a hand edit of the file.
* The plan shows the entry, the file's digest before and after, the key that changes, and exactly what was checked.  ``--confirm DIGEST`` recomputes everything
  and refuses on any difference; the write is ``setup_endpoint.apply``'s own backup, record, atomic replace and load check, with a check that the id is now retired.
* Fail closed: retiring is refused only by LIVE references: the primary endpoint setting; a job role this server alone holds (unless it is marked optional);
  ``qualification_service_units``; any other place in ``controller.json`` that names the id; and, in the controller database (read-only), work that is still going
  (a Fleet requalification job that is not finished, an attempt not completed, a runtime run still running, a telemetry grant still in force), the CURRENT Fleet
  manifest (the one the latest activation event activated) and the CURRENT settings document.  Everything else that names the id is history (finished jobs,
  holds and their events, qualification records, catalog and benchmark records, reviews, baselines, superseded Fleet and settings versions): it is listed in the plan
  as kept, never as a refusal.  A table that names an endpoint but is not classified as live or history here is UNKNOWN and refuses, so a table added later fails
  closed.  A database that does not exist yet has never been initialised; one that exists but cannot be read is UNKNOWN and refuses.
* The network policy is NOT edited (choice recorded in the plan text): an address entry or TLS pin may be shared and is a separate reviewed step, so the plan says
  the entry stays and, when no other endpoint uses it, names ``forgecommand setup endpoint network --remove-target HOST --plan`` to remove it (and its TLS pin).
"""
from __future__ import annotations

import argparse
import json
import shlex
import sqlite3
import stat
from datetime import UTC, datetime
from contextlib import closing
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import model_change as mc
from . import setup_endpoint as se
from .config import Settings
from .errors import ConfigurationError
from .inference_policy import LOOPBACK_HOSTS

RECORD_REMOVE = "endpoint-remove"
# Columns that hold a controller endpoint id exactly, in any table (found by reading the schema, so a table added later is covered), and the stored JSON documents that carry ids.
ID_COLUMNS = ("endpoint_id", "controller_endpoint_id", "reviewer_endpoint_id")
JSON_DOCUMENTS = (("fleet_manifests", "payload_json"), ("fleet_requalify_jobs", "endpoints_json"), ("controller_settings_versions", "document_json"))
# Which rows are LIVE (work still going or the current authority); every other row of a classified table is history.  A table that is in neither list but names an
# endpoint is UNKNOWN (refuses).  ``?`` is the current time (ISO, UTC, written like the stored grant times) where a rule needs it.
LIVE_WHERE: dict[tuple[str, str], str | None] = {
    ("fleet_requalify_jobs", "endpoints_json"): "state IN ('PREPARING','WAITING_FOR_WORK','REQUALIFYING','READY_TO_ACTIVATE','ACTIVATING')",
    ("environment_attempt_bindings", "endpoint_id"): "attempt_id IN (SELECT attempt_id FROM attempts WHERE completed_at IS NULL)",
    ("runtime_adapter_bindings", "endpoint_id"): "runner_id IN (SELECT runner_id FROM runtime_runs WHERE state IN ('PREPARED','STARTING','READY','RUNNING','CANCEL_REQUESTED'))",
    ("machine_telemetry_grants", "endpoint_id"): "ended_at IS NULL AND expires_at > ?",
    ("fleet_manifests", "payload_json"): "payload_sha256 IN (SELECT manifest_digest FROM fleet_activation_events WHERE event_type='ACTIVATED' AND sequence_id=(SELECT max(sequence_id) FROM fleet_activation_events))",
    ("controller_settings_versions", "document_json"): "version=(SELECT max(version) FROM controller_settings_versions)",
}
HISTORY_TABLES = frozenset({"qualification_records", "endpoint_manifest_entries", "endpoint_catalog_observations", "benchmark_targets", "review_decisions", "endpoint_holds", "endpoint_hold_events",
                            "machine_endpoint_baselines", "machine_endpoint_baseline_events"})
OWN_KEYS = ("inference_endpoints", "inference_primary_endpoint_id", "qualification_service_units")


def _no(code: str, what: str, why: str, nxt: str) -> mc.ModelChangeRefusal:
    return se._no(code, what, why, nxt)


def _quote(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _config_mentions(value: Any, endpoint_id: str, where: str) -> list[str]:
    if isinstance(value, dict):
        found = [f"{where}.{key}" for key in value if key == endpoint_id]
        for key, item in value.items():
            found += _config_mentions(item, endpoint_id, f"{where}.{key}")
        return found
    if isinstance(value, list):
        return [hit for index, item in enumerate(value) for hit in _config_mentions(item, endpoint_id, f"{where}[{index}]")]
    return [where] if value == endpoint_id else []


def database_references(database: Path, endpoint_id: str, now: str) -> tuple[list[str], list[str], int | None]:
    """``(live references, history kept, tables read)`` from the controller database, opened read-only; ``None`` tables means the database does not exist yet."""
    try:
        status = database.stat()
    except FileNotFoundError:
        return [], [], None
    except OSError as exc:
        raise _no("UNKNOWN", f"The controller database {database} could not be examined ({type(exc).__name__}).", "Whether a record names this endpoint cannot be told, and the endpoint is kept until it can.",
                  "fix the permissions on the state folder, then run this again.") from None
    if not stat.S_ISREG(status.st_mode):
        raise _no("UNKNOWN", f"The controller database {database} is not an ordinary file.", "Whether a record names this endpoint cannot be told, and the endpoint is kept until it can.", "check the state folder, then run this again.")
    live: list[str] = []
    history: list[str] = []
    unknown: list[str] = []
    try:
        with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True, timeout=5)) as connection:
            connection.execute("PRAGMA query_only=ON")
            tables = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()]
            for table in tables:
                columns = [row[1] for row in connection.execute(f"PRAGMA table_info({_quote(table)})").fetchall()]
                probes = [(column, endpoint_id, "stored record") for column in columns if column in ID_COLUMNS]
                probes += [(column, json.dumps(endpoint_id), "stored document") for document_table, column in JSON_DOCUMENTS if table == document_table and column in columns]
                for column, needle, noun in probes:
                    test = f"{_quote(column)}=?" if noun == "stored record" else f"instr({_quote(column)}, ?)>0"
                    total = connection.execute(f"SELECT count(*) FROM {_quote(table)} WHERE {test}", (needle,)).fetchone()[0]
                    if not total:
                        continue
                    label = f"{table}.{column}"
                    rule = LIVE_WHERE.get((table, column))
                    if rule is None and table not in HISTORY_TABLES:
                        unknown.append(f"{label} ({total} {noun}{'s' if total != 1 else ''})")
                        continue
                    count = 0
                    if rule is not None:
                        params = (needle, now) if "?" in rule else (needle,)
                        count = connection.execute(f"SELECT count(*) FROM {_quote(table)} WHERE {test} AND ({rule})", params).fetchone()[0]
                    if count:
                        live.append(f"{label} ({count} {'row' if noun == 'stored record' else 'document'}{'s' if count != 1 else ''} still in use: {LIVE_WORDS.get(table, 'work that is still going')})")
                    if total - count:
                        history.append(f"{label} ({total - count} {noun}{'s' if total - count != 1 else ''})")
    except (sqlite3.Error, OSError, ValueError) as exc:
        raise _no("UNKNOWN", f"The controller database {database} could not be read ({type(exc).__name__}).", "Whether a record names this endpoint cannot be told, and the endpoint is kept until it can.",
                  "stop whatever is writing it or repair it (forgecommand doctor), then run this again.") from None
    if unknown:
        raise _no("UNKNOWN", f"The controller database has records that name {endpoint_id!r} in a table this command cannot tell is history or work in progress: {'; '.join(unknown[:6])}.",
                  "Retiring the endpoint could leave live work pointing at it, so it is kept until that is known.", "keep the endpoint, or report this message so the table can be classified.")
    return live, history, len(tables)


LIVE_WORDS = {"fleet_requalify_jobs": "a requalification job that has not finished", "environment_attempt_bindings": "an attempt that has not completed",
              "runtime_adapter_bindings": "a run that has not finished", "machine_telemetry_grants": "a telemetry grant still in force",
              "fleet_manifests": "the current Fleet manifest", "controller_settings_versions": "the current settings document"}


def _policy_note(body: dict[str, Any], entry: dict[str, Any], remaining: list[Any]) -> str:
    host = urlsplit(str(entry.get("url"))).hostname
    if not host or host in LOOPBACK_HOSTS:
        return "This server is on this machine, so no network-policy entry is involved."
    policy = body.get("inference_network_policy")
    listed = isinstance(policy, dict) and (host in policy.get("private_targets", []) or any(isinstance(t, dict) and t.get("address") == host for t in policy.get("tls", [])))
    shared = any(isinstance(other, dict) and urlsplit(str(other.get("url"))).hostname == host for other in remaining)
    if not listed:
        return f"The network policy has no entry for {host}, so nothing there needs attention."
    return (f"The network-policy entry for {host} stays. "
            + (f"Another endpoint still uses {host}, so keep it." if shared else f"No other endpoint uses it, so you may remove it (and its TLS pin, if any) with: forgecommand setup endpoint network --remove-target {host} --plan (read the plan, then confirm it)."))


def build(settings: Settings, *, endpoint_id: str, reason: str | None) -> dict[str, Any]:
    """The removal plan: pure reads (the file and the controller database), no write.  Refuses, with what/why/next, while anything names the endpoint."""
    if not se.ENDPOINT_ID.fullmatch(endpoint_id or ""):
        raise _no("ID", f"{(endpoint_id or '')[:80]!r} is not a usable endpoint id.", "An id is a short lower-case name used in later commands.", "use the id shown by: forgecommand setup endpoint list.")
    path = mc.controller_config_path(settings)
    before, body, _status = mc.read_config(path)
    pool = body.get("inference_endpoints")
    if not isinstance(pool, dict) or not isinstance(pool.get("endpoints"), list):
        raise _no("NOT_FOUND", f"No model server called {endpoint_id!r} is configured.", "This configuration has no inference_endpoints list to remove from.", "check the id with: forgecommand setup endpoint list.")
    entries = [item for item in pool["endpoints"] if isinstance(item, dict) and item.get("endpoint_id") == endpoint_id]
    if len(entries) != 1:
        raise _no("NOT_FOUND", f"No model server called {endpoint_id!r} is configured." if not entries else f"{endpoint_id!r} is declared more than once.",
                  "Only a single, configured endpoint can be removed.", "check the id with: forgecommand setup endpoint list.")
    entry = entries[0]
    if entry.get("retired") is True:
        raise _no("ALREADY_RETIRED", f"The model server {endpoint_id!r} is already retired.", "Nothing needs to change; it is kept so stored records that name it still resolve.", "nothing to do; see all of them with: forgecommand setup endpoint list.")
    remaining = [item for item in pool["endpoints"] if item is not entry and not (isinstance(item, dict) and item.get("retired") is True)]
    if body.get("inference_primary_endpoint_id") == endpoint_id:
        others = ", ".join(sorted(str(o.get("endpoint_id")) for o in remaining if isinstance(o, dict))) or "none yet"
        raise _no("PRIMARY", f"{endpoint_id!r} is the primary model server.", "Retiring it would leave the controller with no primary server.",
                  f"make another endpoint the primary first (other endpoints: {others}; see: forgecommand model change), or keep this one.")
    roles = entry.get("model_roles") if isinstance(entry.get("model_roles"), list) else []
    sole = [role for role in roles if not any(isinstance(o, dict) and role in (o.get("model_roles") or []) for o in remaining)]
    if sole and entry.get("optional") is not True:
        raise _no("ROLE", f"{endpoint_id!r} is the only model server for the role {', '.join(map(str, sole))}.", "Other work depends on that role, and retiring the only server for it would leave it unserved.",
                  "add another server for that role first (forgecommand setup endpoint add), or keep this one.")
    units = body.get("qualification_service_units")
    if isinstance(units, dict) and endpoint_id in units:
        raise _no("UNITS", f"qualification_service_units names {endpoint_id!r} ({json.dumps(units[endpoint_id], sort_keys=True)}).",
                  "Retiring the endpoint would leave that entry pointing at a server that is no longer used, and it is not deleted without you.",
                  "this release has no command to clear that entry; keep the endpoint, or have the administrator remove the qualification_service_units entry first.")
    elsewhere = [hit for key, value in body.items() if key not in OWN_KEYS for hit in _config_mentions(value, endpoint_id, key)]
    if elsewhere:
        raise _no("CONFIG_REF", f"controller.json names {endpoint_id!r} in {', '.join(elsewhere[:5])}.", "Retiring the endpoint would leave that setting pointing at a server that is no longer used.",
                  "change that setting first, or keep the endpoint.")
    live, history, tables = database_references(Path(settings.database), endpoint_id, datetime.now(UTC).isoformat(timespec="seconds"))
    if live:
        raise _no("DB_REF", f"The controller database still has work or current settings that use {endpoint_id!r}: {'; '.join(live[:6])}.",
                  "Work that is still going, the current Fleet and the current settings must not be left using a server that is retired.",
                  "wait for the work to finish (or stop it), replace the Fleet or setting that names it, then run this again; or keep the endpoint.")
    new_body = json.loads(before.decode("utf-8"))
    for item in new_body["inference_endpoints"]["endpoints"]:
        if isinstance(item, dict) and item.get("endpoint_id") == endpoint_id:
            item["retired"] = True
    after = mc.render_config(new_body)
    try:
        Settings.from_body(Path(settings.root), json.loads(after.decode("utf-8")))
    except ConfigurationError as exc:
        raise _no("INVALID", "The configuration this would write does not load.", str(exc)[:400], "keep the endpoint, or report this message.") from None
    checked = ["it is not the primary endpoint (inference_primary_endpoint_id)",
               "no job role depends on it alone" if not sole else "it is the only server for some role, but it is marked optional",
               "no qualification_service_units entry names it", "no other setting in controller.json names it",
               (f"the controller database ({tables} tables, read-only): no unfinished work, current Fleet manifest or current settings document names it" if tables is not None
                else "no controller database exists yet (it was never initialized), so no record can name it")]
    note = _policy_note(body, entry, remaining)
    changed = {f"inference_endpoints.endpoints[{endpoint_id}].retired": {"before": "not set (the endpoint is in use)", "after": "true (the entry is kept, unchanged otherwise; it is skipped everywhere a server is chosen)"}}
    inputs = {"endpoint_id": endpoint_id, "entry_sha256": se._sha(se._canonical(entry)), "reason": reason, "checked": checked, "database_tables": tables}
    digest = se._sha(se._canonical({"action": "remove", "before_sha256": se._sha(before), "after_sha256": se._sha(after), "inputs": inputs}))
    return {"endpoint_id": endpoint_id, "removing": entry, "checked": checked, "policy_note": note, "history_kept": history, "changed_keys": changed, "before_sha256": se._sha(before), "after_sha256": se._sha(after),
            "inputs": inputs, "digest": digest, "_after": after, "_before": before}


def _retired(settings: Settings, endpoint_id: str) -> None:
    if any(item.endpoint_id == endpoint_id for item in settings.inference_endpoints) or not any(item.endpoint_id == endpoint_id for item in settings.retired_endpoints):
        raise ConfigurationError(f"the endpoint {endpoint_id} is not retired in the configuration")


def apply(settings: Settings, plan: dict[str, Any], *, actor: str) -> dict[str, Any]:
    return se.apply(settings, plan, actor=actor, action="setup endpoint remove", record_directory=RECORD_REMOVE, check=lambda loaded: _retired(loaded, plan["endpoint_id"]))


def add_parser(endpoint_sub: Any) -> None:
    remove = endpoint_sub.add_parser("remove", help="retire one model server endpoint (plan, then confirm; refused while live work or settings use it)",
                                     description="Marks one endpoint entry in controller.json as retired; the entry is kept so stored records still resolve, and nothing chooses or contacts it. It is refused, with the reason, "
                                                 "while it is the primary endpoint, a role's only server, named in qualification_service_units or another setting, or used by unfinished work, the current Fleet or the "
                                                 "current settings. Finished records that name it are kept and never block. The network policy is not edited.")
    remove.add_argument("endpoint_id", metavar="ENDPOINT_ID", help="the configured model server to retire (see: forgecommand setup endpoint list)")
    remove.add_argument("--reason", help="why, recorded beside the backup")
    choice = remove.add_mutually_exclusive_group(required=True)
    choice.add_argument("--plan", action="store_true", help="show the exact change, what was checked and the digest that confirms it, then stop; nothing changes")
    choice.add_argument("--confirm", metavar="DIGEST", help="make the change the plan showed; refused if the file or anything checked differs from the plan")


def run(args: argparse.Namespace, settings: Settings, confirm: str | None) -> int:
    from . import cli
    plan = build(settings, endpoint_id=args.endpoint_id, reason=args.reason)
    base = {"endpoint_id": plan["endpoint_id"], "removing": plan["removing"], "checked": plan["checked"], "kept_history": [f"{line}: kept; they still resolve to the retired entry" for line in plan["history_kept"]],
            "network_policy": plan["policy_note"], "changes": plan["changed_keys"]}
    if confirm is None:
        command = f"forgecommand --root {cli._root(args.root)} setup endpoint remove {args.endpoint_id}" + (f" --reason {shlex.quote(args.reason)}" if args.reason else "")
        cli.emit({"status": "PLAN", **base, "digest": plan["digest"], "next": [f"Nothing was changed. To retire this endpoint run: {command} --confirm {plan['digest']}"]})
        return cli.EXIT_CONFIRMATION_REQUIRED
    if confirm != plan["digest"]:
        raise _no("CHANGED", "That digest is not this removal's digest.", "The file, the endpoint or something that was checked is not what the plan described, or this is a different command.", "make a new plan with --plan and read it again.")
    from .intents import recorded_local_actor
    done = apply(settings, plan, actor=recorded_local_actor(Path(settings.database).parent))
    cli.emit({"status": "RETIRED", **base, **done, "next": ["The running controller reads config/controller.json again before it starts new work, once no worker is running.",
                                                           "The network-policy entry, if any, was not changed. " + plan["policy_note"]]})
    return cli.EXIT_OK
