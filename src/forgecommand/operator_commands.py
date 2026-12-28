"""The one place that builds the commands ForgeCommand recommends to an operator (F-054).

Every surface that shows a command (attention items, Status and health ``next_action`` text, the requalify steps, doctor remediations, the
dashboard, command-line hints) builds it here, so they agree and a command can be copied and run as shown.  A value ForgeCommand knows is
filled in: the endpoint and Fleet from the active Fleet, the service unit from ``qualification_service_units`` in controller.json, the actor
from the current operating-system user (or the signed-in principal on the dashboard) and a sensible default reason.  A value that really is
unknown is shown as a concrete, labelled example with a one-line explanation, never as a bare placeholder such as UNIT or NAME.
"""

from __future__ import annotations

import contextlib
import contextvars
import getpass
import re
import shlex
from collections.abc import Iterator
from typing import Any

from .config import MachineServiceSource

# What to do on an installation that names no model yet (doctor and the Status page say it in these words).
NO_MODEL_NEXT_STEP = ("Add a model: declare a local model server with `forgecommand setup endpoint add ENDPOINT_ID --url ADDRESS` (or on the Admin page: Models, Add), then qualify it; "
                      "or add a hosted model or an agent command-line tool as a model connection (example: forgecommand models add local-one --kind local-model --endpoint your-endpoint-id; "
                      "`forgecommand models list` shows the kinds and what exists).")
EXAMPLE_UNIT_NOTE = ("(example name only: use the name of the service that runs this model server, found with: systemctl --user list-units. "
                     "To record it once, run: forgecommand setup endpoint telemetry ENDPOINT_ID --local --plan. "
                     "If the unit runs the server in a container, add --container NAME)")
EXAMPLE_UNIT_FORMAT = "your-{endpoint_id}-service.service"

REASONS = {
    "qualify": "Qualified the model for this Fleet after checking it",
    "requalify": "Requalified the active Fleet because its qualification needed renewing",
    "model_change": "Recorded a change to the model server",
    "model_rollback": "Rolled back the model change",
    "model_apply": "Applied the reviewed model change plan",
    "token": "Issued a read token for the dashboard",
    "approve": "Approved after reviewing the summary",
    "reject": "Rejected after reviewing the summary",
    "retry": "Retried after review",
    "cancel": "No longer needed",
    "acknowledge": "Failure reviewed; the preserved result was handled",
    "clear": "Emergency stop cleared after checking the cause",
}

# What counts as a bare placeholder when a recommended command is checked (see ``placeholder_tokens``).
_BARE = re.compile(r"(?<![A-Za-z0-9_-])(UNIT|ENDPOINT|FLEET|NAME|TEXT|ID|FILE|DIGEST|PATH|ACTOR|REASON|PLAN)(?![A-Za-z0-9_-])|<[A-Za-z][^<>\n]*>")
_EXAMPLE = re.compile(r"\((?:example|for example)[^()]*(?:\([^()]*\)[^()]*)*\)")


def os_actor() -> str:
    """The current operating-system user, as a safe actor label; ``operator`` when it cannot be read."""
    try:
        name = getpass.getuser()
    except Exception:  # noqa: BLE001 - no usable account name is a normal condition in some containers
        name = ""
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "-", name)[:64].strip("-.")
    return cleaned or "operator"


ACTOR_PLACEHOLDER = "<your-name>"
_placeholder_actor: contextvars.ContextVar[bool] = contextvars.ContextVar("forgecommand_placeholder_actor", default=False)


@contextlib.contextmanager
def suggestion_actor_placeholder() -> Iterator[None]:
    """While active (the controller enters it for every HTTP request), suggested commands show ``<your-name>`` instead of the controller
    host's operating-system login, which an API answer must not reveal.  Recorded actors still use ``os_actor`` and are never affected."""
    token = _placeholder_actor.set(True)
    try:
        yield
    finally:
        _placeholder_actor.reset(token)


def suggested_actor() -> str:
    """The actor to write into SUGGESTED command text: the neutral placeholder in an API answer, else the current operating-system user."""
    return ACTOR_PLACEHOLDER if _placeholder_actor.get() else os_actor()


def in_api_answer() -> bool:
    """True while an API answer is being written (see ``suggestion_actor_placeholder``), which must carry no path of the controller host."""
    return _placeholder_actor.get()


def _q(value: str) -> str:
    return shlex.quote(value)


def git_in_checkout(checkout: Any) -> str:
    """The start of a suggested Git command for a checkout: ``git -C '<path>'`` (quoted, so a path with a space pastes back whole), or plain
    ``git`` in an API answer, which must not reveal the controller host's paths (the reader runs it in their own copy of the project)."""
    return "git" if _placeholder_actor.get() else f"git -C {_q(str(checkout))}"


def _telemetry_source(settings: Any, endpoint_id: str) -> Any:
    try:
        return settings.telemetry_source(endpoint_id) if settings is not None else None
    except Exception:  # noqa: BLE001 - unreadable settings fall back to the labelled example
        return None


SHORTENED_NOTE = " (The rest of this text is too long to show.)"


def bounded_words(value: Any, limit: int) -> str:
    """``value`` within ``limit`` characters, never cut inside a command: it ends after a sentence that is outside backticks or, when there
    is none, before the first command, and says that the rest is left out."""
    text = str(value)
    if len(text) <= limit:
        return text
    room = max(0, limit - len(SHORTENED_NOTE))
    end = 0
    for match in re.finditer(r"[.;](?=\s)", text[:room + 1]):
        if match.end() <= room and text.count("`", 0, match.start()) % 2 == 0:
            end = match.end()
    if not end:
        head = text[:room].partition("`")[0]
        end = max(head.rfind(" "), 0)
    return (text[:end].rstrip() + SHORTENED_NOTE)[:limit].strip()


def service_unit_argument(settings: Any, endpoint_id: str) -> tuple[str, str]:
    """(``--service-unit ...`` text, a trailing labelled-example note or an empty string).

    The configured unit is used when ``qualification_service_units`` names one; an endpoint without one gets a concrete example unit name and
    the one-line explanation of the value."""
    source = _telemetry_source(settings, endpoint_id)
    if isinstance(source, MachineServiceSource):
        return f"--telemetry-machine {_q(source.machine)} --machine-service {_q(source.service)}", ""
    if source is not None:
        unit, system = source.unit, source.system
        return f"--service-unit {_q(str(unit))}" + (" --system-service" if system else ""), ""
    return f"--service-unit {_q(EXAMPLE_UNIT_FORMAT.format(endpoint_id=endpoint_id))}", " " + EXAMPLE_UNIT_NOTE


def service_status_command(settings: Any, endpoint_id: str, unit: str | None = None, system: bool | None = None) -> str:
    """``systemctl [--user] status UNIT`` for the service that runs an endpoint's model server (F-050).

    A unit passed in (the one a run was started with) wins; otherwise ``qualification_service_units`` is used; an endpoint with neither gets
    the same concrete example name ``service_unit_argument`` uses, followed by its one-line explanation."""
    if not unit:
        source = _telemetry_source(settings, endpoint_id)
        if isinstance(source, MachineServiceSource):
            return f"check service {source.service} on machine {source.machine} (its worker reports it)"
        if source is None:
            return f"systemctl --user status {_q(EXAMPLE_UNIT_FORMAT.format(endpoint_id=endpoint_id))}{' ' + EXAMPLE_UNIT_NOTE}"
        unit, system = source.unit, source.system
    return f"systemctl {'' if system else '--user '}status {_q(str(unit))}"


def qualification_run_command(settings: Any, endpoint_id: str, fleet_id: str | None = None, *, actor: str | None = None, reason: str | None = None,
                              activate: bool = True) -> str:
    """``forgecommand qualification run`` for one endpoint of the (active) Fleet, ready to run."""
    unit, note = service_unit_argument(settings, endpoint_id)
    parts = ["forgecommand qualification run", f"--endpoint {_q(endpoint_id)}"]
    if fleet_id:
        parts.append(f"--fleet-id {_q(fleet_id)}")
    parts += [unit, f"--actor {_q(actor or suggested_actor())}", f"--reason {_q(reason or REASONS['qualify'])}"]
    if activate:
        parts.append("--activate")
    return " ".join(parts) + note


def requalify_fleet_command(*, actor: str | None = None, reason: str | None = None) -> str:
    return f"forgecommand qualification requalify-fleet --actor {_q(actor or suggested_actor())} --reason {_q(reason or REASONS['requalify'])}"


def max_risk_command(endpoint_id: str, risk: str) -> str:
    """HO-RUN-12: the guided command that lets a model server take work up to ``risk`` (it shows the change first and writes nothing until confirmed)."""
    return f"forgecommand setup setting max_risk --endpoint {_q(endpoint_id)} --set {_q(risk)}"


_ROOTED_COMMANDS = re.compile(r"\bforgecommand (?=(?:task cancel|token issue|setup setting max_risk|setup endpoint add-roles)\b)")


def words_with_root(text: str, root: str | None) -> str:
    """``text`` with ``--root`` and the quoted root put into its cancel, max-risk and add-roles commands, for a terminal; no root, or a command that has one, changes nothing.
    It works on the words as shown, so the stored words (and the digest made from them) never carry the root."""
    start = f"forgecommand --root {_q(str(root))} " if root else ""
    return _ROOTED_COMMANDS.sub(lambda _match: start, text) if root else text


def risk_shortfall_words(shortfall: Any, endpoint_of: Any) -> str:
    """HO-RUN-12: a plan or task at a risk no model here takes, in plain words with both cures.  ``endpoint_of`` turns a capability id into the endpoint name the command takes."""
    servers = "; ".join(f"{endpoint_of(capability_id) or capability_id} takes work up to {max_risk} risk" for capability_id, max_risk in shortfall.offered[:4])
    first = endpoint_of(shortfall.offered[0][0]) or shortfall.offered[0][0]
    return (f"No model here takes {shortfall.risk} risk work for the role '{shortfall.role}' ({servers}), so this work would never start. "
            f"To go on, lower the request's risk to {shortfall.highest} (describe the work again and choose {shortfall.highest.lower()} risk), "
            f"or raise the model's max risk with the guided command: {max_risk_command(first, shortfall.risk)} (it shows the change first).")


def model_change_command(settings: Any, endpoint_id: str, *, actor: str | None = None, reason: str | None = None) -> str:
    unit, note = service_unit_argument(settings, endpoint_id)
    return (f"forgecommand model change --endpoint {_q(endpoint_id)} --actor {_q(actor or suggested_actor())} --reason {_q(reason or REASONS['model_change'])} {unit}" + note)


def fleet_draft_command(endpoint_id: str, current_fleet_id: str, profile_id: str | None = None, extra_flags: str = "") -> str:
    """``forgecommand fleet draft`` for a new version of a Fleet: the next free-looking id after the current one and the current profile.

    ``extra_flags`` (e.g. ``--completion-seconds 240``) is added after the endpoint, for a draft that changes a case time limit (FC-QT-b)."""
    from .fleet_ids import suggest_fleet_id
    new_id = suggest_fleet_id(current_fleet_id, {current_fleet_id}, current_fleet_id)
    command = f"forgecommand fleet draft --fleet-id {_q(new_id)} --deployment-profile-id {_q(profile_id or 'my-deployment')} --endpoint {_q(endpoint_id)}" + (f" {extra_flags}" if extra_flags else "") + " > fleet.json"
    return command if profile_id else command + " (example name: any short name you choose for this deployment)"


def token_issue_command(principal: str | None = None) -> str:
    return f"forgecommand token issue --principal {_q(principal or suggested_actor())} --kind human --scope read --expires-in 30d"


def account_setup_code_command(name: str | None = None) -> str:
    return f"forgecommand account setup-code {_q(name or suggested_actor())}"


def account_create_command() -> str:
    return f"forgecommand account create {_q(suggested_actor())} --role admin"


NO_SIGN_IN_FACT = "no way to sign in yet: no active access token, no active account with a password or a setup code, and no sign-in provider"


def no_sign_in_words() -> str:
    """The plain words for an authenticated listener that cannot start because nothing could sign in yet (P3-01), with the two ways to fix it."""
    return (f"{NO_SIGN_IN_FACT}. Create an account (`{account_create_command()}`) and issue its setup code (`{account_setup_code_command()}`), "
            f"or issue an access token (`{token_issue_command()}`)")


def reason_argument(kind: str) -> str:
    """``--reason "..."`` carrying the default reason sentence for a decision, quoted for a shell."""
    return f"--reason {_q(REASONS[kind])}"


def primary_endpoint_id(settings: Any) -> str:
    """The configured primary inference endpoint, else the first configured one; a concrete example name only when none exists at all."""
    try:
        primary = getattr(settings, "inference_primary_endpoint_id", None)
        if primary:
            return str(primary)
        endpoints = list(getattr(settings, "inference_endpoints", ()) or ())
        if endpoints:
            return str(endpoints[0].endpoint_id)
    except Exception:  # noqa: BLE001
        pass
    return "primary-model"


def placeholder_tokens(text: str) -> list[str]:
    """Bare placeholder tokens (UNIT, ENDPOINT, FLEET, NAME, TEXT, ID, ... or an angle-bracket form) in a recommended command.

    A token inside a labelled example, "(example ...)", is allowed.  Used by the tests that cover every surface."""
    return [match.group(0) for match in _BARE.finditer(_EXAMPLE.sub("", text))]
