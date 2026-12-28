"""``setup endpoint network`` (P4-05): look at, and change, the inference network policy in ``controller.json`` without editing it by hand.

* ``--show`` (read-only): the private targets, the TLS pins (address, port, mode, pin), whether plain HTTP is allowed and an acknowledgement is held, and which endpoints use each address.
* ``--remove-target ADDRESS`` takes the address out of ``private_targets`` and removes every TLS entry for it.  Refused while a non-retired endpoint still connects to it.
* ``--statement TEXT`` replaces the plain-HTTP acknowledgement with the sha256 of the new statement (the text itself is never stored).
* ``--clear-plain-http`` switches plain HTTP off and drops the acknowledgement and ``insecure_network``.  Refused while a non-retired endpoint uses plain HTTP off this machine.
* Each change is planned first (pure reads, a digest) and made only with ``--confirm DIGEST``, by ``setup_endpoint.apply``'s own backup, record, atomic replace and load check.
* A policy with no target left cannot exist (the section needs at least one), so removing the last target removes the whole section, which leaves loopback only.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import shlex
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import model_change as mc
from . import setup_endpoint as se
from .config import Settings
from .errors import ConfigurationError
from .inference_policy import LOOPBACK_HOSTS, InferenceNetworkPolicy, active_grant_check

RECORD_NETWORK = "endpoint-network"
RESTART_NOTE = "The running controller reads config/controller.json again before it starts new work, once no worker is running; a restart is only needed to be sure it has."


def _no(code: str, what: str, why: str, nxt: str) -> mc.ModelChangeRefusal:
    return se._no(code, what, why, nxt)


def _canon(text: str) -> str:
    try:
        return str(se._normalised(ipaddress.ip_address(text.strip().strip("[]"))))
    except ValueError:
        return text.strip().lower()


def _read(settings: Settings) -> tuple[bytes, dict[str, Any], Any, InferenceNetworkPolicy | None, list[dict[str, Any]]]:
    path = mc.controller_config_path(settings)
    before, body, status = mc.read_config(path)
    raw = body.get("inference_network_policy")
    try:
        state = Path(settings.database).parent      # the controller's own seam (config.py): bound to its trust root and grant store, so a machine or pinned TLS address reads as the controller will judge it
        policy = None if raw is None else InferenceNetworkPolicy.from_body(raw).bound_to(state).with_grant_check(active_grant_check(state / "controller.sqlite3", settings.endpoint_urls()))
    except ConfigurationError as exc:
        raise _no("POLICY", "The inference_network_policy in controller.json is not valid.", str(exc)[:300],
                  "run forgecommand setup setting repair (it shows what it changes first), restart the controller, then run this again.") from None
    pool = body.get("inference_endpoints")
    items = pool.get("endpoints") if isinstance(pool, dict) and isinstance(pool.get("endpoints"), list) else []
    return before, body, status, policy, [item for item in items if isinstance(item, dict) and item.get("retired") is not True]


def _host(entry: dict[str, Any]) -> str | None:
    try:
        host = urlsplit(str(entry.get("url"))).hostname
    except ValueError:
        return None
    return _canon(host) if host else None


def _off_machine(entries: list[dict[str, Any]]) -> list[tuple[str, str, str]]:
    """``(endpoint id, host, scheme)`` of every non-retired endpoint that is not on this machine."""
    found = []
    for entry in entries:
        host = _host(entry)
        if host and host not in LOOPBACK_HOSTS:
            found.append((str(entry.get("endpoint_id")), host, urlsplit(str(entry.get("url"))).scheme))
    return found


def show(settings: Settings) -> dict[str, Any]:
    _before, _body, _status, policy, entries = _read(settings)
    users = _off_machine(entries)
    if policy is None:
        return {"status": "NETWORK_POLICY", "policy": "none", "summary": "No inference network policy is declared, so only model servers on this machine are reachable.",
                "private_targets": [], "tls": [], "allow_plain_http": False, "acknowledgement_held": False, "insecure_network": False,
                "next": ["To reach a server on another machine, add it with forgecommand setup endpoint add (for example forgecommand setup endpoint add ID --url URL ...; it declares the exact address)."]}
    targets = [{"target": target, "used_by": [name for name, host, _scheme in users if _covered_by(target, host)]} for target in policy.targets]
    pins = [{"address": entry.address, "port": entry.port, "mode": entry.mode, "pin_sha256": entry.pin_sha256, "ca_pem_sha256": entry.ca_pem_sha256, "machine_id": entry.machine_id,
             "used_by": [name for name, host, _scheme in users if host == entry.address]} for entry in policy.tls]
    return {"status": "NETWORK_POLICY", "policy": "declared", "private_targets": targets, "tls": pins, "allow_plain_http": policy.allow_plain_http,
            "acknowledgement_held": policy.acknowledgement is not None, "insecure_network": policy.insecure_network, "plain_http_in_force": policy.plain_http_acknowledged,
            "plain_http_used_by": [name for name, _host_, scheme in users if scheme == "http"],
            "next": ["Nothing was changed. To remove an address: forgecommand setup endpoint network --remove-target ADDRESS --plan. To replace the plain-HTTP statement: --statement \"TEXT\" --plan. "
                     "To switch plain HTTP off: --clear-plain-http --plan."]}


def _covered_by(target: str, host: str) -> bool:
    try:
        return ipaddress.ip_address(host) in ipaddress.ip_network(target, strict=False)
    except ValueError:
        return host == target.lower()


def _plain_users(entries: list[dict[str, Any]]) -> list[str]:
    return [name for name, _host_, scheme in _off_machine(entries) if scheme == "http"]


def _finish(settings: Settings, action: str, before: bytes, body: dict[str, Any], new_policy: dict[str, Any] | None, inputs: dict[str, Any], changed: dict[str, Any],
            notes: list[str], checked: list[str]) -> dict[str, Any]:
    new_body = json.loads(before.decode("utf-8"))
    if new_policy is None:
        new_body.pop("inference_network_policy", None)
    else:
        new_body["inference_network_policy"] = new_policy
    after = mc.render_config(new_body)
    try:
        Settings.from_body(Path(settings.root), json.loads(after.decode("utf-8")))
    except ConfigurationError as exc:
        raise _no("INVALID", "The configuration this would write does not load.", str(exc)[:400],
                  "keep the policy as it is (for example another endpoint's TLS pin may rely on the address), or report this message.") from None
    digest = se._sha(se._canonical({"action": f"network-{action}", "before_sha256": se._sha(before), "after_sha256": se._sha(after), "inputs": inputs}))
    return {"action": action, "checked": checked, "notes": notes, "changed_keys": changed, "before_sha256": se._sha(before), "after_sha256": se._sha(after), "inputs": inputs,
            "digest": digest, "_after": after, "_before": before, "_expected": new_policy, "endpoint_id": ""}


def build_remove(settings: Settings, *, address: str, reason: str | None) -> dict[str, Any]:
    text = _canon(address or "")
    before, body, _status, policy, entries = _read(settings)
    raw = body.get("inference_network_policy")
    listed = [t for t in (raw or {}).get("private_targets", []) if _canon(str(t)) == text] if isinstance(raw, dict) else []
    pins = [t for t in (raw or {}).get("tls", []) if isinstance(t, dict) and _canon(str(t.get("address"))) == text] if isinstance(raw, dict) else []
    if policy is None or not (listed or pins):
        raise _no("UNKNOWN_TARGET", f"{address[:80]!r} is not in the inference network policy.", "Only an address that is listed there can be removed.",
                  "see what is listed with: forgecommand setup endpoint network --show.")
    using = [name for name, host, _scheme in _off_machine(entries) if host == text]
    if using:
        names = ", ".join(repr(n) for n in using)
        raise _no("IN_USE", f"The model server {names} still connects to {text}.", "Taking the address out of the policy would stop the controller reaching that server.",
                  "retire the server first: " + "; ".join(f"forgecommand setup endpoint remove {n} --plan" for n in using) + ", then run this again.")
    new = {key: value for key, value in raw.items()}
    new["private_targets"] = [t for t in raw["private_targets"] if _canon(str(t)) != text]
    if "tls" in raw:
        new["tls"] = [t for t in raw["tls"] if not (isinstance(t, dict) and _canon(str(t.get("address"))) == text)]
        if not new["tls"]:
            del new["tls"]
    notes: list[str] = []
    dropped = False
    if not new["private_targets"]:
        dropped = True
        notes.append("This is the last private target, and a policy needs at least one, so the whole inference_network_policy section is removed. Only model servers on this machine are reachable afterward, and the plain-HTTP setting and acknowledgment are removed with it.")
    still_http = bool(_plain_users(entries))
    if not dropped and (new.get("allow_plain_http") or new.get("acknowledgement")) and not still_http:
        notes.append("No model server uses plain HTTP off this machine anymore, but allow_plain_http, the acknowledgment and insecure_network stay as they are. To switch them off: "
                     "forgecommand setup endpoint network --clear-plain-http --plan.")
    if not listed:
        notes.append(f"{text} was not listed as a target of its own (a wider range covers it), so only its TLS pin is removed.")
    if not dropped:
        try:
            state = Path(settings.database).parent
            after_policy = InferenceNetworkPolicy.from_body(new).bound_to(state).with_grant_check(active_grant_check(state / "controller.sqlite3", settings.endpoint_urls()))
        except ConfigurationError as exc:
            raise _no("INVALID", f"Removing {text} would leave the policy invalid.", str(exc)[:300], "remove the TLS entries that depend on it first, or keep the address.") from None
        lost = [name for name, host, _scheme in _off_machine(entries) if policy.allows_address(host) and not after_policy.allows_address(host)]
        if lost:
            raise _no("IN_USE", f"The model server {', '.join(repr(n) for n in lost)} would no longer be reachable.", "Its address is only allowed through this entry.",
                      "retire it first: " + "; ".join(f"forgecommand setup endpoint remove {n} --plan" for n in lost) + ", then run this again.")
    elif any(policy.allows_address(host) for _n, host, _s in _off_machine(entries)):
        raise _no("IN_USE", "Model servers off this machine still rely on the policy.", "Removing its last target would stop the controller reaching them.", "retire them first (for example forgecommand setup endpoint remove ID --plan), then run this again.")
    changed = {"inference_network_policy.private_targets": {"before": list(policy.targets), "after": [] if dropped else list(after_policy.targets)},
               "inference_network_policy.tls": {"before": [t.address for t in policy.tls], "after": [] if dropped else [t.address for t in after_policy.tls]}}
    checked = [f"no non-retired model server connects to {text}", "the policy that would be written loads"]
    return _finish(settings, "remove-target", before, body, None if dropped else new, {"address": text, "reason": reason, "checked": checked}, changed, notes, checked)


def build_statement(settings: Settings, *, statement: str | None, reason: str | None) -> dict[str, Any]:
    if not (statement or "").strip():
        raise _no("STATEMENT", "No statement was given.", "The acknowledgment is the sha256 of a sentence a person wrote accepting unencrypted traffic; it cannot be empty.",
                  "add --statement \"<a sentence saying you accept it, for example: I accept unencrypted traffic to my model servers on my own network>\".")
    sha = se._statement_digest(statement)
    before, body, _status, policy, _entries = _read(settings)
    if policy is None:
        raise _no("POLICY", "There is no inference network policy, so there is no acknowledgment to replace.", "The acknowledgment belongs to a declared policy.",
                  "add a model server on another machine first (for example forgecommand setup endpoint add ... --private-target ADDRESS --plain-http-statement TEXT).")
    if policy.acknowledgement == sha:
        raise _no("UNCHANGED", "That statement is already the one on record.", "Nothing needs to change.", "nothing to do; give a different --statement to replace it.")
    new = dict(body["inference_network_policy"])
    new["acknowledgement"] = sha
    notes = ["This replaces the earlier agreement. The text of the old statement is not stored (only its sha256 was), and the new text is not stored either; the sha256 is.",
             "allow_plain_http is " + ("on" if policy.allow_plain_http else "off") + " and is not changed by this."]
    changed = {"inference_network_policy.acknowledgement": {"before": policy.acknowledgement, "after": sha}}
    checked = ["the statement is not empty and is within the length limit", "the policy that would be written loads"]
    return _finish(settings, "statement", before, body, new, {"statement_sha256": sha, "reason": reason, "checked": checked}, changed, notes, checked)


def build_clear(settings: Settings, *, reason: str | None) -> dict[str, Any]:
    before, body, _status, policy, entries = _read(settings)
    if policy is None:
        raise _no("POLICY", "There is no inference network policy.", "There is no plain-HTTP setting to clear.", "nothing to do.")
    if not (policy.allow_plain_http or policy.acknowledgement or policy.insecure_network):
        raise _no("UNCHANGED", "Plain HTTP is already off and no acknowledgment is held.", "Nothing needs to change.", "nothing to do.")
    using = _plain_users(entries)
    if using:
        raise _no("IN_USE", f"The model server {', '.join(repr(n) for n in using)} uses plain http:// off this machine.", "Switching plain HTTP off would stop the controller reaching it.",
                  "retire it first (" + "; ".join(f"forgecommand setup endpoint remove {n} --plan" for n in using) + "), or move it to https:// with a pin, then run this again.")
    new = dict(body["inference_network_policy"])
    new["allow_plain_http"] = False
    new["insecure_network"] = False
    new.pop("acknowledgement", None)
    changed = {"inference_network_policy.allow_plain_http": {"before": policy.allow_plain_http, "after": False},
               "inference_network_policy.acknowledgement": {"before": "held" if policy.acknowledgement else None, "after": None},
               "inference_network_policy.insecure_network": {"before": policy.insecure_network, "after": False}}
    checked = ["no non-retired model server uses plain http:// off this machine", "the policy that would be written loads"]
    notes = ["The private targets and TLS pins stay. Adding a plain-HTTP server later needs a new statement."]
    return _finish(settings, "clear-plain-http", before, body, new, {"reason": reason, "checked": checked}, changed, notes, checked)


def apply(settings: Settings, plan: dict[str, Any], *, actor: str) -> dict[str, Any]:
    expected = plan["_expected"]

    def check(loaded: Settings) -> None:
        held = loaded.inference_network_policy
        want = None if expected is None else InferenceNetworkPolicy.from_body(expected).to_body()
        if (None if held is None else held.to_body()) != want:
            raise ConfigurationError("the loaded inference network policy is not the one the plan described")
    return se.apply(settings, plan, actor=actor, action=f"setup endpoint network {plan['action']}", record_directory=RECORD_NETWORK, check=check)


def add_parser(endpoint_sub: Any) -> None:
    network = endpoint_sub.add_parser("network", help="show or change the inference network policy (private targets, TLS pins, plain-HTTP acknowledgment); plan, then confirm",
                                      description="Shows the inference network policy in controller.json, or changes it: remove an address (and its TLS pin), replace the plain-HTTP statement, or switch plain HTTP off. "
                                                  "Every change is planned first and made only with --confirm DIGEST; the previous file is kept as a backup.")
    what = network.add_mutually_exclusive_group(required=True)
    what.add_argument("--show", action="store_true", help="read-only: the targets, pins, plain-HTTP state and which servers use each address")
    what.add_argument("--remove-target", metavar="ADDRESS", help="remove this address from the private targets, and every TLS pin for it")
    what.add_argument("--statement", metavar="TEXT", help="replace the plain-HTTP acknowledgment with the sha256 of this new statement")
    what.add_argument("--clear-plain-http", action="store_true", help="switch plain HTTP off and drop the acknowledgment")
    network.add_argument("--reason", help="why, recorded beside the backup")
    network.add_argument("--plan", action="store_true", help="show the exact change, what was checked and the digest that confirms it, then stop; nothing changes")
    network.add_argument("--confirm", metavar="DIGEST", help="make the change the plan showed; refused if the file or anything checked differs from the plan")


def run(args: argparse.Namespace, settings: Settings, confirm: str | None) -> int:
    from . import cli
    if args.show:
        cli.emit(show(settings))
        return cli.EXIT_OK
    if confirm is None and not args.plan:
        raise _no("FORM", "Say whether to plan or confirm.", "A change is shown first and made only with the digest of what was shown.", "add --plan, or --confirm DIGEST after reading a plan.")
    if args.remove_target is not None:
        plan, flag = build_remove(settings, address=args.remove_target, reason=args.reason), f"--remove-target {shlex.quote(args.remove_target)}"
    elif args.statement is not None:
        plan, flag = build_statement(settings, statement=args.statement, reason=args.reason), f"--statement {shlex.quote(args.statement)}"
    else:
        plan, flag = build_clear(settings, reason=args.reason), "--clear-plain-http"
    root = str(cli._root(args.root))
    base = {"action": plan["action"], "checked": plan["checked"], "notes": plan["notes"], "changes": plan["changed_keys"], "before_sha256": plan["before_sha256"], "after_sha256": plan["after_sha256"]}
    if confirm is None:
        command = f"forgecommand --root {root} setup endpoint network {flag}" + (f" --reason {shlex.quote(args.reason)}" if args.reason else "")
        cli.emit({"status": "PLAN", **base, "digest": plan["digest"], "next": [f"Nothing was changed. To make this change run: {command} --confirm {plan['digest']}", RESTART_NOTE]})
        return cli.EXIT_CONFIRMATION_REQUIRED
    if confirm != plan["digest"]:
        raise _no("CHANGED", "That digest is not this change's digest.", "The file, the endpoints or something that was checked is not what the plan described, or this is a different command.", "make a new plan with --plan and read it again.")
    from .intents import recorded_local_actor
    done = apply(settings, plan, actor=recorded_local_actor(Path(settings.database).parent))
    cli.emit({"status": "NETWORK_POLICY_CHANGED", **base, **done, "next": [RESTART_NOTE, f"See the result: forgecommand --root {root} setup endpoint network --show"]})
    return cli.EXIT_OK
