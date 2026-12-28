"""The web face of the adapter lifecycle (PX-1f): what a signed-in administrator reads and does about adapters, in plain words.

``AdapterLifecycle`` owns the facts and the ledger.  This module adds only presentation and wording around them:

* **Fixed words by refusal kind.**  The lifecycle's own error texts may carry a file path (the allowlist and module errors name files) or a profile's validation detail, so no answer given
  through the web passes exception text on.  ``refusal`` classifies the failure and answers with a fixed sentence that says what failed, why it matters and the next step.
* **Who did it.**  An enablement event's actor is a raw principal id (a command-line identity, a device name, or ``session:<id>``, the first half of a bearer credential).  ``who`` turns it
  into "the workstation", a device name, or an account with the device label, and never shows the raw session id.
* **The routing effect.**  The adapter with the lowest id among the enabled and selectable ones is selected for a role, so enabling one can quietly take a role from another.  ``routing`` and
  ``effect`` say which adapter is selected for each role now and what a given enablement would change.  Informational: it is outside the plan digest, so the digest equals
  the digest that ``adapter enable --plan`` prints at the workstation for that adapter.
* **Selected is not the same as given a review.**  ``review_limit`` says when the review path does not use the adapter selected for reviews: cloud use above all, then a refusal that goes to a person.

Nothing here writes, contacts a remote, runs a conformance check, or runs adapter code (the reads use ``adapter_read.MetadataAdapterLifecycle``).
"""
from __future__ import annotations

import json
import re
from typing import Any, Mapping

from . import accounts as acc
from .cloud_access import CloudAccess, adapter_is_cloud
from .errors import ConductorError

ADMIN_WORDS = "Turning adapters on or off needs an administrator account. Ask an administrator to do it, or to change your role."
SCOPE_WORDS = ("This sign-in cannot read or change adapters. A person signed in as an administrator on a device with the full set of actions can; a read-only sign-in, automation and the emergency "
               "administrator cannot. The workstation can use its command line (forgecommand adapter status). Nothing was done.")
NO_ACCOUNT_WORDS = ("This device does not belong to a person's account, so it cannot read or change adapters. Sign in with an administrator account, or use the workstation command line "
                    "(forgecommand adapter status). Nothing was done.")
SIGN_IN_WORDS = ("This kind of sign-in cannot read or change adapters. Use a signed-in administrator session (turning an adapter on, or restarting it, also needs a fresh confirmation), or the workstation "
                 "command line (forgecommand adapter status). Nothing was changed.")
NO_PROOF_WORDS = ("Turning on an adapter from a signed-in session needs a fresh confirmation that it is you. Read the adapter's plan, then confirm with your password or authenticator code, "
                  "then turn it on again. Nothing was enabled. (At the workstation, `forgecommand adapter enable {id} --plan` and the confirmation of its digest need no step-up.)")
ID_MARK = "{id}"
GENERIC_ID = "(the adapter's id)"


def with_id(words: str, adapter_id: str | None = None) -> str:
    """``words`` with the adapter id named in each recommended command (a command is never given with a bare placeholder); with no id in scope, "(the adapter's id)"."""
    return words.replace(ID_MARK, adapter_id if adapter_id else GENERIC_ID)


_ADAPTER_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}")


def adapter_id_or_none(target: Any) -> str | None:
    """The target as an adapter id for the words of a refusal, or ``None`` (the generic "(the adapter's id)") when it is not of an adapter id's form: a command is never given with text the sender chose."""
    return target if isinstance(target, str) and _ADAPTER_ID.fullmatch(target) else None


def no_proof_words(adapter_id: str | None = None) -> str:
    return with_id(NO_PROOF_WORDS, adapter_id)

FACTS_WORDS = "The adapter's state could not be read, so nothing was done. Read the adapters again, or run forgecommand adapter status at the workstation."
PLAN_MOVED_WORDS = ("The adapter's plan changed after you read it (its Fleet, qualification or conformance state moved), so nothing was enabled and no confirmation was used. "
                    "Read the plan again, check it, then turn the adapter on.")
RESTART_MOVED_WORDS = ("The adapter's restart plan changed after you read it (its Fleet, qualification or conformance state moved, or the benchmark run id on its record changed), so nothing was changed and no confirmation was used. "
                       "Read the plan again, check it, then restart the adapter.")
NO_RESTART_PROOF_WORDS = ("Restarting an adapter from a signed-in session needs a fresh confirmation that it is you. Read the adapter's restart plan, confirm with your password or "
                          "authenticator code, then restart it again. Nothing was changed. (At the workstation, `forgecommand adapter restart {id} --plan` and the confirmation of its "
                          "digest need no step-up.)")
RESTART_REFUSED_LEAD = "The adapter was not restarted and is still turned on, because turning it on again would be refused now. "
RESTART_UNRECORDED_WORDS = "The controller could not record turning it on (see the controller log)."


def no_restart_proof_words(adapter_id: str | None = None) -> str:
    return with_id(NO_RESTART_PROOF_WORDS, adapter_id)

# kind -> (words, status class).  The classes are mapped to the intent errors by the caller: "missing", "conflict", "invalid", "unavailable".
WORDS: dict[str, tuple[str, str]] = {
    "already": ("This adapter is already enabled, so there is nothing to turn on. Read the adapters again to see its state.", "conflict"),
    "removed": ("This adapter was removed and cannot be turned on again. Register a profile under a new id at the workstation (forgecommand adapter register).", "conflict"),
    "unregistered": ("This adapter is not registered with the controller. Register it at the workstation (forgecommand adapter register), then read the adapters again.", "missing"),
    "no_binding": ("This adapter has no Fleet endpoint and qualification attached, so it cannot be turned on. Register a profile bound to an active Fleet capability at the workstation "
                   "(forgecommand adapter register).", "conflict"),
    "binding_stale": ("This adapter's Fleet endpoint or role qualification is not current (the Fleet or its qualification changed since the adapter was registered), so it cannot be turned on. "
                      "Rebind it at the workstation (forgecommand adapter rebind {id} --plan), or activate a current Fleet.", "conflict"),
    "not_conformant": ("This adapter has no passing conformance result for its exact profile, so it cannot be turned on. Run the conformance check at the workstation "
                       "(forgecommand adapter conformance {id} --conformance-id {id}-recheck --plan; each new check needs a conformance id that has not been used before, "
                       "and the plan prints the command that runs the check), then read the plan again.", "conflict"),
    "module_changed": ("The adapter's implementation no longer matches what was proven or what the allowlist pins, so it cannot be turned on. Run the conformance check again at the workstation "
                       "(forgecommand adapter conformance {id} --conformance-id {id}-recheck --plan; each new check needs a conformance id that has not been used before, "
                       "and the plan prints the command that runs the check), then read the plan again.", "conflict"),
    "built_in": ("This adapter is a built-in catalog entry with no test transport, so it cannot be turned on here. Its existing built-in routing is unchanged.", "conflict"),
    "benchmark": ("The benchmark run you named is not known. A benchmark id is evidence only: leave it out, or record the run first.", "invalid"),
    "plan_moved": ("The adapter's plan changed after you read it (its Fleet, qualification or conformance state moved). Read the plan again, check it, then turn the adapter on.", "conflict"),
    "not_enabled": ("This adapter is not enabled, so there is nothing to turn off. Read the adapters again to see its state.", "conflict"),
    "not_on": ("This adapter is not turned on, so there is nothing to restart. Read the adapters again to see its state. Only a turned-on adapter can be restarted.", "conflict"),
    "restart_moved": ("The adapter's restart plan changed after you read it (its Fleet, qualification or conformance state moved, or the benchmark run id on its record changed). Read the plan again, check it, then restart the adapter.",
                      "conflict"),
    "allowlist": ("The controller could not read the adapter allowlist or the module files it pins, so adapters cannot be read or changed from here. "
                  "Run forgecommand doctor at the workstation and fix what it names.", "unavailable"),
    "other": ("The controller could not read this adapter's state, so nothing was changed. Run forgecommand adapter status at the workstation to see the adapter.", "unavailable"),
}
_KINDS = (
    ("already", re.compile(r"is already enabled")),
    ("removed", re.compile(r"was removed \(tombstoned\)")),
    ("unregistered", re.compile(r"is not registered")),
    ("no_binding", re.compile(r"has no Fleet endpoint and qualification binding")),
    ("binding_stale", re.compile(r"Fleet endpoint or role qualification is not currently valid")),
    ("not_conformant", re.compile(r"no registry conformance run|not CONFORMANT")),
    ("module_changed", re.compile(r"different module bytes|no longer passes validation")),
    ("built_in", re.compile(r"built-in catalog entry")),
    ("benchmark", re.compile(r"Benchmark run .* is unknown")),
    ("plan_moved", re.compile(r"does not match the current enablement plan")),
    ("not_on", re.compile(r"must be turned on to be restarted")),
    ("restart_moved", re.compile(r"does not match the current restart plan")),
    ("not_enabled", re.compile(r"it must be ")),
)
LOAD_NOTE = "The adapter's module is checked and loaded only when you turn it on. This page reads records and the allowlist and runs no adapter code."
ROLES = ("planner", "reviewer")
PLANNER_NOTE = "No routing uses the planner role today, so turning on a planner adapter changes no routing."

PERSON_WORDS = "A review can still go to a person instead, for example when the project's operating policy, the required tier or the independence check refuses the selected adapter."
# cloud_access decision codes that stop cloud use for every piece of work, with the words for each.
CLOUD_STOPS = {"OFF": "cloud connections are off", "LOCKED": "the air-gapped lock is on", "UNREADABLE": "the cloud settings could not be read"}
CLOUD_STOPPED_WORDS = ("{who} needs a cloud connection and {stop}, so it is given no review now. Reviews go to a reviewer on the reviewer job list that needs no cloud connection, "
                       "or to a person, and no other adapter takes them.")
CLOUD_CONDITION_WORDS = ("{who} needs a cloud connection, so it is given a review only when that work allows cloud use: the repository's cloud access, or for a Work request the choice made "
                         "on the request. A run asked to use local models only does not use it. Any other review goes to a reviewer on the reviewer job list that needs no cloud connection, "
                         "or to a person, and no other adapter takes it.")
# The Adapters card's shorter form of the two sentences above.  It links to the guide section that holds every condition; the sheets, where someone is about to confirm, keep the full words.
CLOUD_CARD_WORDS = "{who} needs a cloud connection, so it is given a review only when that work allows cloud use. Even then, a review can still go to a person."

NOT_SELECTED_LEAD = "It is turned on, but it is not being selected. "
# AdapterLifecycle.passed_over code -> why.  The card and the command line give the same reason and each its own way out.
NOT_SELECTED_WHY = {
    "newer_result": "A conformance check has run since it was turned on. The new check passed, but selection accepts only the result that was recorded when the adapter was turned on. ",
    "not_passed": "The newest conformance check for it did not pass. ",
    "module": "The implementation on the adapter allowlist is not the one it was turned on with. ",
    "implementation": "The adapter allowlist does not give one usable implementation for it. ",
    "rebind": "Since it was bound, its Fleet was deactivated or changed, another Fleet was activated, or its qualification changed. ",
    "binding": "The Fleet it is bound to is not active, or its qualification cannot be used now (it may have expired). Activate the Fleet or qualify the model again. ",
    "profile": "Its stored profile no longer passes validation. ",
}
_CHECK_THEN_RESTART = "Run the conformance check again at the workstation (the guide shows the command). When it passes, select Restart."
# AdapterLifecycle.passed_over code -> (why and what to do, command to run at the workstation or None).  A command is shown only when it runs as printed.
NOT_SELECTED: dict[str, tuple[str, str | None]] = {
    code: (NOT_SELECTED_WHY[code] + then, command) for code, then, command in (
        ("newer_result", "To have it selected again, select Restart.", None),
        ("not_passed", _CHECK_THEN_RESTART, None),
        ("module", _CHECK_THEN_RESTART, None),
        ("implementation", "Correct the allowlist at the workstation (the guide shows how), then select Refresh.", None),
        ("rebind", "At the workstation, run this command. It prints the plan for a renewed copy of the adapter, or says why one cannot be made.", "forgecommand adapter rebind {id} --plan"),
        ("binding", "At the workstation, this command gives the controller's reason, under fleet_binding.", "forgecommand adapter probe {id}"),
        ("profile", "Turn it off, then register a corrected profile under a new id at the workstation (the guide shows how).", None),
    )
}
RESTART_COMMAND = "forgecommand adapter restart {id} --plan"
# The same codes at the command line: (what to do, command or None).  Restart is named where it is the way out.
NOT_SELECTED_CLI: dict[str, tuple[str, str | None]] = {
    "newer_result": ("To have it selected again, restart it. This command prints the restart plan and the command that confirms it.", RESTART_COMMAND),
    "not_passed": ("Run the conformance check again (the guide shows the command). When it passes, restart it with this command.", RESTART_COMMAND),
    "module": ("If no conformance check has passed since the allowlist changed, run one (the guide shows the command). Then restart it with this command.", RESTART_COMMAND),
    "implementation": ("Correct the allowlist (the guide shows how).", None),
    "rebind": ("This command prints the plan for a renewed copy of the adapter, or says why one cannot be made.", "forgecommand adapter rebind {id} --plan"),
    "binding": ("This command gives the controller's reason, under Fleet binding.", "forgecommand adapter probe {id}"),
    "profile": ("Turn it off, then register a corrected profile under a new id (the guide shows how).", None),
}
PROBE_REASON_ABOVE = "The controller's reason is above, under Fleet binding."
# After a conformance run on a turned-on adapter, in place of the lines above.
RUN_NEEDS_RESTART = ("Warning: this adapter is turned on, and the new result is not in force until you restart it. It is not being selected until then. "
                     "This command prints the restart plan and the command that confirms it.")
RUN_DID_NOT_PASS = "Warning: this check did not pass. The adapter is turned on but is not selected until a check passes and it is restarted. After a check passes, restart it with this command."


def not_selected_at_the_workstation(why: str, adapter_id: str, *, probing: bool = False) -> tuple[str, str | None]:
    """The command line's words (and command) for an enabled adapter that selection passes over.  ``probing``: the words follow that adapter's own probe report."""
    then, command = NOT_SELECTED_CLI[why]
    if probing and why == "binding":
        then, command = PROBE_REASON_ABOVE, None
    return NOT_SELECTED_LEAD + NOT_SELECTED_WHY[why] + then, None if command is None else with_id(command, adapter_id)


def after_conformance_run(why: str, adapter_id: str, outcome: str) -> tuple[str, str | None]:
    """What a registry conformance run with ``outcome`` left to do for a turned-on adapter that selection passes over for ``why``."""
    if outcome == "CONFORMANT" and why in {"newer_result", "module"}:
        return RUN_NEEDS_RESTART, with_id(RESTART_COMMAND, adapter_id)
    if outcome != "CONFORMANT" and why in {"not_passed", "module"}:
        return RUN_DID_NOT_PASS, with_id(RESTART_COMMAND, adapter_id)
    return not_selected_at_the_workstation(why, adapter_id)


def kind_of(exc: BaseException) -> str:
    """The refusal kind of a lifecycle failure, from its text (never passed on)."""
    text = str(exc)
    for kind, pattern in _KINDS:
        if pattern.search(text):
            return kind
    return "other"


def refusal(exc: BaseException, adapter_id: str | None = None) -> tuple[str, str]:
    """``(fixed words, status class)`` for a failure of the lifecycle's builders; the exception text is never part of the answer.  The adapter id, when known, is named in any command."""
    words, status_class = WORDS[kind_of(exc)]
    return with_id(words, adapter_id), status_class


def restart_refusal(exc: BaseException, adapter_id: str | None = None) -> tuple[str, str]:
    """``refusal`` for a restart that changed nothing.  Where the reason is one of the Turn on checks, the words first say that the adapter is still on."""
    kind = kind_of(exc)
    words, status_class = refusal(exc, adapter_id)
    return (words if kind in {"not_on", "restart_moved", "unregistered", "allowlist", "other"} else RESTART_REFUSED_LEAD + words), status_class


def restart_off_words(cause: BaseException, adapter_id: str | None = None) -> str:
    """The fixed answer when a restart turned the adapter off and turning it on again was refused."""
    why = RESTART_UNRECORDED_WORDS if kind_of(cause) in {"allowlist", "other"} else refusal(cause, adapter_id)[0]
    return f"The adapter is now turned off. The restart turned it off, and turning it on again was refused: {why} After fixing that, select Turn on."


def who(db: Any, actor: Any) -> str:
    """An enablement event's actor in words: the workstation, a device name, or an account with the device label.  Never the raw ``session:`` id."""
    value = str(actor or "")
    if value.startswith("local:"):
        return "the workstation"
    if value.startswith("emergency"):
        return "the emergency administrator"
    if acc.is_session_principal(value):
        account = acc.account_of_principal(db, value)
        label = acc.device_label_in(db, value)
        return f"{account['name']} ({label})" if account is not None else label
    return value or "an unknown sign-in"


def _roles_of(item: dict[str, Any]) -> list[str]:
    return [str(role) for role in item.get("roles", [])]


def review_limit(db: Any, payload: Mapping[str, Any], who: str) -> dict[str, Any]:
    """When the adapter selected for reviews is not given one, in fixed words: ``words``, and ``blocked`` when it is given none at all now.  ``who`` names it.  Reads only.
    A cloud adapter that depends on the work also has ``short_words``, which the card shows with a link to the guide section.

    The review path (``ReviewPipelineMixin._model_review``) sets a cloud adapter aside for the reviewer job list when the work may not use cloud connections.  Only the stops
    that hold for every piece of work are read here (``decision(None)``).  A repository's grant, a Work request's own choice and a local-only run belong to one piece of
    work, so they are stated as a condition.
    """
    if not adapter_is_cloud(payload):
        return {"words": PERSON_WORDS, "blocked": False}
    stop = CLOUD_STOPS.get(CloudAccess(db).decision(None).code)
    if stop is not None:
        return {"words": CLOUD_STOPPED_WORDS.format(who=who, stop=stop), "blocked": True}
    return {"words": CLOUD_CONDITION_WORDS.format(who=who) + " " + PERSON_WORDS, "short_words": CLOUD_CARD_WORDS.format(who=who), "blocked": False}


def _stored_limit(db: Any, adapter_id: str, who: str) -> str:
    """``review_limit``'s words for a registered adapter, from its stored profile."""
    row = db.query("SELECT payload_json FROM assistant_adapter_profiles WHERE adapter_id=?", (adapter_id,))[0]
    return review_limit(db, json.loads(row["payload_json"]), who)["words"]


def routing(lifecycle: Any) -> dict[str, Any]:
    """Which adapter is selected for each role now (the lowest id among the enabled, selectable ones), when the one selected for reviews is not given one
    (``review_limit``, ``None`` with no such adapter), and the note about the planner role.  Reads only.
    """
    serving: dict[str, str | None] = {}
    limit: dict[str, Any] | None = None
    for role in ROLES:
        try:
            chosen = lifecycle.select(role)
        except ConductorError:
            chosen = None
        serving[role] = None if chosen is None else chosen.adapter_id
        if role == "reviewer" and chosen is not None:
            limit = review_limit(lifecycle.db, chosen.profile.envelope.payload, "It")
    return {"serving": serving, "review_limit": limit, "planner_note": PLANNER_NOTE}


def effect(db: Any, serving: dict[str, str | None], adapter_id: str, roles: list[str]) -> dict[str, Any]:
    """What enabling ``adapter_id`` would change for each of its roles, as informational facts (the lowest adapter id is selected for a role).

    For reviews the words end with ``review_limit`` of the adapter that would be selected afterward.
    """
    rows = []
    for role in ROLES:
        if role not in roles:
            continue
        current = serving.get(role)
        if role == "planner":
            rows.append({"role": role, "serving_now": current, "takes_over": False, "displaces": None, "words": PLANNER_NOTE})
        elif current is None:
            rows.append({"role": role, "serving_now": None, "takes_over": True, "displaces": None,
                         "words": "No adapter serves reviews now, so reviews follow the reviewer job list. This adapter would be selected for reviews instead. "
                                  + _stored_limit(db, adapter_id, "This adapter")})
        elif adapter_id < current:
            rows.append({"role": role, "serving_now": current, "takes_over": True, "displaces": current,
                         "words": f"This adapter would be selected for reviews in place of {current}: the adapter with the lowest id is selected. Reviews already running keep the adapter they "
                                  f"started with. {_stored_limit(db, adapter_id, 'This adapter')}"})
        else:
            rows.append({"role": role, "serving_now": current, "takes_over": False, "displaces": None,
                         "words": f"{current} stays selected for reviews: the adapter with the lowest id is selected. This adapter would stand by. {_stored_limit(db, current, current)}"})
    return {"roles": rows}


def restart_effect(lifecycle: Any, serving: str | None, adapter_id: str, roles: list[str]) -> dict[str, Any]:
    """What restarting the turned-on adapter ``adapter_id`` would change for each of its roles, with ``serving`` selected for reviews now.  Informational, like ``effect``.

    After a restart the adapter passes selection (its plan would be refused otherwise), so the one selected then is the lower id of it and the best of the others.
    """
    rows = []
    for role in ROLES:
        if role not in roles:
            continue
        if role == "planner":
            rows.append({"role": role, "serving_now": None, "takes_over": False, "displaces": None, "words": PLANNER_NOTE})
            continue
        other = lifecycle.select(role, without=adapter_id)
        after = adapter_id if other is None or adapter_id < other.adapter_id else other.adapter_id
        takes_over = after == adapter_id and serving != adapter_id
        if serving == adapter_id:
            words = f"This adapter is selected for reviews now and stays selected for reviews after the restart. {_stored_limit(lifecycle.db, adapter_id, 'This adapter')}"
        elif takes_over and serving is None:
            words = f"No adapter serves reviews now. After the restart this adapter would be selected for reviews. {_stored_limit(lifecycle.db, adapter_id, 'This adapter')}"
        elif takes_over:
            words = (f"After the restart this adapter would be selected for reviews in place of {serving}: the adapter with the lowest id is selected. Reviews already running keep the "
                     f"adapter they started with. {_stored_limit(lifecycle.db, adapter_id, 'This adapter')}")
        else:
            words = f"{after} stays selected for reviews: the adapter with the lowest id is selected. This adapter would stand by. {_stored_limit(lifecycle.db, after, after)}"
        rows.append({"role": role, "serving_now": serving, "takes_over": takes_over, "displaces": serving if takes_over else None, "words": words})
    return {"roles": rows}


def not_selected(why: str | None, adapter_id: str) -> dict[str, str | None] | None:
    """The card's fixed words (and command) for an enabled adapter that selection passes over; ``None`` when it is not passed over."""
    if why is None:
        return None
    words, command = NOT_SELECTED[why]
    return {"words": NOT_SELECTED_LEAD + words, "command": None if command is None else with_id(command, adapter_id)}


def turn_off_effect(lifecycle: Any, serving: str | None, adapter_id: str, roles: list[str]) -> dict[str, Any]:
    """What turning off the enabled adapter ``adapter_id`` would change for reviews, with ``serving`` selected for them now: ``changes_selection``, ``selected_after``
    (``None`` with no adapter) and fixed ``words``.  The successor comes from ``select`` with this one left out, so it passes the same checks.  Reads only.
    """
    changes = serving == adapter_id
    after = serving
    if changes:
        chosen = lifecycle.select("reviewer", without=adapter_id)
        after = None if chosen is None else chosen.adapter_id
    if "reviewer" not in roles:
        words = "It does not have the reviewer role, so turning it off does not change which adapter is selected for reviews. No routing uses the planner role today."
    elif changes and after is not None:
        words = f"{after} would be selected for reviews instead: of the other turned-on adapters that can be selected, it has the lowest id. {_stored_limit(lifecycle.db, after, after)}"
    elif changes:
        words = "No other adapter would be selected for reviews, so later reviews pick a reviewer from the reviewer job list under the same allowlists and gates, or a person."
    elif after is not None:
        words = f"{after} stays selected for reviews, so turning this one off does not change which adapter is selected. {_stored_limit(lifecycle.db, after, after)}"
    else:
        words = ("No adapter serves reviews now, and turning this one off does not change that. Later reviews pick a reviewer from the reviewer job list under the same "
                 "allowlists and gates, or a person.")
    return {"changes_selection": changes, "selected_after": after, "words": words}


def adapters_view(db: Any, lifecycle: Any) -> dict[str, Any]:
    """Every registered adapter for the Admin page: id, digest, kind, roles, state, implementation id, conformance outcome and events (with who, when and why), whether selection passes
    over an enabled one (``not_selected``), the benchmark run id on its current ENABLED record (``benchmark_run_id``, present only for an enabled one, None when the record has none), what turning an enabled one off would change (``if_turned_off``), and what serves each role now."""
    status = lifecycle.status()
    passed = lifecycle.passed_over()
    routed = routing(lifecycle)
    items = []
    for item in status["adapters"]:
        events = [{"event_id": event["event_id"], "event_type": event["event_type"], "recorded_at": event["recorded_at"], "actor": who(db, event["actor"]), "reason": event["reason"]}
                  for event in item["events"]]
        items.append({"adapter_id": item["adapter_id"], "digest": item["digest"], "adapter_kind": item["adapter_kind"], "roles": _roles_of(item), "state": item["state"],
                      "implementation_id": item["implementation_id"], "registry_conformance": item["registry_conformance"], "events": events,
                      "not_selected": not_selected(passed.get(item["adapter_id"]), item["adapter_id"]),
                      "if_turned_off": turn_off_effect(lifecycle, routed["serving"]["reviewer"], item["adapter_id"], _roles_of(item)) if item["state"] == "ENABLED" else None,
                      **({"benchmark_run_id": item["benchmark_run_id"]} if item["state"] == "ENABLED" else {})})
    return {"adapters": items, "routing": routed, "load_note": LOAD_NOTE}


def plan_view(lifecycle: Any, adapter_id: str, benchmark_run_id: str | None) -> dict[str, Any]:
    """The enablement plan (the same plan and digest ``adapter enable --plan`` prints) with the routing effect beside it.  Reads only; refusals are the lifecycle's, to be mapped by ``refusal``."""
    plan = lifecycle.enable_plan(adapter_id, benchmark_run_id=benchmark_run_id)
    roles = _roles_of(lifecycle.status(adapter_id)["adapters"][0])
    return {"plan": plan, "plan_digest": plan["payload_sha256"], "effect": effect(lifecycle.db, routing(lifecycle)["serving"], adapter_id, roles), "load_note": LOAD_NOTE}


def restart_benchmark_words(payload: Mapping[str, Any]) -> str:
    """The command line's sentence under a restart plan: the benchmark run id the restart will record, and where it came from."""
    run_id, source = payload["benchmark_run_id"], payload["benchmark_run_id_source"]
    if source == "none":
        return "The record of the last time this adapter was turned on has no benchmark run id and you gave none, so the restart records none."
    origin = "as you gave it with --benchmark-run-id" if source == "given" else "carried over from the record of the last time this adapter was turned on"
    return f"Benchmark run the restart will record: {run_id}, {origin}."


def restart_view(lifecycle: Any, adapter_id: str, benchmark_run_id: str | None) -> dict[str, Any]:
    """``plan_view`` for a restart: the same plan and digest ``AdapterLifecycle.restart`` confirms, with its routing effect.  Reads only; refusals are mapped by ``restart_refusal``."""
    plan = lifecycle.restart_plan(adapter_id, benchmark_run_id=benchmark_run_id)
    roles = _roles_of(lifecycle.status(adapter_id)["adapters"][0])
    return {"plan": plan, "plan_digest": plan["payload_sha256"], "effect": restart_effect(lifecycle, routing(lifecycle)["serving"]["reviewer"], adapter_id, roles), "load_note": LOAD_NOTE}
