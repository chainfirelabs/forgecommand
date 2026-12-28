"""Model connections and the ordered job lists that use them (Stage 17b.1, D-027, D-028, D-038).

ForgeCommand does not prescribe which model plans, reviews, advises on approvals or answers.  An administrator adds **connections** (one model each), an operator
assigns each **job** an ordered list of them, and the controller walks that list.  Both are controller settings (``models.connections``, ``jobs.assignments``), empty
on a fresh install: no connection and no job entry exists until a person makes it.

* A **local model** connection names a Fleet inference endpoint by its id.  It is a local or private-network server, never a cloud route.
* An **agent command-line tool** connection names a kind of tool, the model name to ask it for, an optional effort level from that kind's own list, and a label.  It is always
  a cloud route.  The program is found on the controller's ``PATH``; an absolute path may be set, but only from the workstation command line (the admin page cannot choose
  what program the controller runs).
* A **hosted API** connection (Stage 17b.2) names which API it speaks (``api``), where it is (``base_url``: https, a host name, no user name, query or fragment), the model name, the name
  of a stored key (``key``; the key's hosts must include the address's host) and an optional effort level that API offers.  It is a cloud route.  The key's value is never part of a
  connection or of any setting.

This module is pure: it validates and describes values.  It starts nothing and reads no database.  Names of the tool kinds live in the adapter module that implements them
(``adapter_builtins``); nothing here assumes one.
"""
from __future__ import annotations

import os
import re
import urllib.parse
from typing import Any, Mapping

from .adapter_builtins import HOSTED_APIS, HOSTED_KIND, TOOL_KINDS, TOOL_MODEL_NAME
from .errors import ConductorError

LOCAL_MODEL = "local-model"
JOBS = ("planner", "reviewer", "approval_recommender", "answerer")
JOB_WORDS = {"planner": "Planner", "reviewer": "Reviewer", "approval_recommender": "Approval advice", "answerer": "Answerer"}
JOB_SENTENCE = {"planner": "plan requests", "reviewer": "review changed work", "approval_recommender": "advise on approvals", "answerer": "answer questions and sort requests"}
# The Fleet role a local model must hold to do each job (Fleet roles are free text; the answer role keeps the name it has always had).
JOB_ROLES = {"planner": "planner", "reviewer": "reviewer", "approval_recommender": "approval_recommender", "answerer": "answer"}
LIST_END = {
    "planner": "then a person (the request is not planned until a planner is connected)",
    "reviewer": "then a person (the work goes to human review)",
    "approval_recommender": "then nothing (no advice is shown; the person decides unaided)",
    "answerer": "then the person (asked to choose question or work)",
}
LIST_EMPTY = {
    "planner": "A person plans the request until a planner is connected.",
    "reviewer": "The work goes to human review.",
    "approval_recommender": "No advice is shown, so the person decides unaided.",
    "answerer": "The person is asked to choose question or work.",
}
MAX_LIST = 5
MAX_CONNECTIONS = 20
MAX_ENCODED_BYTES = 12_000
QUALIFICATION_DAYS = 30
EXPIRY_WARNING_DAYS = 7

CONNECTION_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
MODEL_NAME = TOOL_MODEL_NAME
ENDPOINT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._()&'/-]{0,59}$")
# A host name: lower-case labels of letters, digits and hyphens joined by dots (an address literal is not a host name here).  Keys are bound to hosts of this form.
DNS_HOST = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")
KEY_NAME = re.compile(r"^[a-z][a-z0-9-]{0,47}$")
CONNECTION_FIELDS = ("id", "kind", "label", "endpoint_id", "model", "effort", "executable", "api", "base_url", "key")
HOSTED_FIELDS = ("api", "base_url", "key")
WORKSTATION_ONLY_FIELDS = ("executable",)
WORKSTATION_ONLY_WORDS = ("The program a connection runs decides what the controller starts on this machine, so an absolute program path can be set only at the workstation command "
                          "(forgecommand models add or change with --executable). Nothing was changed.")


class ConnectionInvalid(ConductorError):
    """A connection or a job list that is not allowed; the message says what and how to fix it.  Nothing was changed."""


def kinds() -> tuple[str, ...]:
    """Every kind a connection may have: the local model, the agent command-line tool kinds, then the hosted API."""
    return (LOCAL_MODEL, *TOOL_KINDS, HOSTED_KIND)


def kinds_words() -> str:
    return ", ".join(kinds())


def _text(value: Any, what: str, pattern: re.Pattern[str], example: str) -> str:
    text = value.strip() if isinstance(value, str) else None
    if not text or not pattern.fullmatch(text):
        raise ConnectionInvalid(f"{what} {str(value)[:60]!r} is not allowed. {example} Nothing was changed.")
    return text


def checked_executable(value: Any) -> str:
    """An absolute program path with no relative parts; whether it is a safe, executable regular file is judged when the tool is inspected."""
    text = value.strip() if isinstance(value, str) else None
    if not text or len(text) > 4096 or "\x00" in text or not os.path.isabs(text) or ".." in text.split("/") or text == "/" or any(ord(char) < 32 or ord(char) == 127 for char in text):
        raise ConnectionInvalid(f"The program path {str(value)[:80]!r} must be an absolute path such as /usr/local/bin/<program>, with no '..'. Nothing was changed.")
    return os.path.normpath(text)


def canonical_connection(raw: Any) -> dict[str, Any]:
    """One connection in its stored form (only the fields its kind uses, plain strings), or ``ConnectionInvalid`` in plain words."""
    if not isinstance(raw, Mapping):
        raise ConnectionInvalid("A model connection is a set of named values (id, kind and the values that kind needs). Nothing was changed.")
    extra = sorted(set(raw) - set(CONNECTION_FIELDS))
    if extra:
        raise ConnectionInvalid(f"A model connection has no field called {', '.join(repr(str(item)[:30]) for item in extra[:3])}. Its fields are: {', '.join(CONNECTION_FIELDS)}. Nothing was changed.")
    connection_id = _text(raw.get("id"), "The connection id", CONNECTION_ID, "Use 1 to 40 lowercase letters, digits or hyphens, starting with a letter or digit, for example local-1.")
    kind = raw.get("kind")
    if kind not in kinds():
        raise ConnectionInvalid(f"The kind {str(kind)[:40]!r} is not one this controller knows. The kinds are: {kinds_words()}. Nothing was changed.")
    label = _text(raw.get("label") if raw.get("label") not in (None, "") else connection_id, "The label", LABEL, "Use up to 60 plain characters (letters, digits, spaces and . _ ( ) & ' / -).")
    out: dict[str, Any] = {"id": connection_id, "kind": kind, "label": label}
    if kind != HOSTED_KIND:
        for name in HOSTED_FIELDS:
            if raw.get(name) not in (None, ""):
                raise ConnectionInvalid(f"{name} belongs to a hosted API connection, not to a {'local model' if kind == LOCAL_MODEL else 'agent command-line tool'}. Nothing was changed.")
    if kind == HOSTED_KIND:
        return _hosted(raw, out)
    if kind == LOCAL_MODEL:
        out["endpoint_id"] = _text(raw.get("endpoint_id"), "The endpoint id", ENDPOINT_ID, "A local model names a model endpoint of the Fleet (see `forgecommand fleet status`).")
        for name in ("model", "effort", "executable"):
            if raw.get(name) not in (None, ""):
                raise ConnectionInvalid(f"A local model connection is set by its endpoint alone; {name} belongs to an agent command-line tool. Nothing was changed.")
        return out
    out["model"] = _text(raw.get("model"), "The model name", MODEL_NAME, "Use 1 to 100 of letters, digits and . _ : / -, starting with a letter or a digit, as the tool spells the model.")
    if raw.get("endpoint_id") not in (None, ""):
        raise ConnectionInvalid("An agent command-line tool connection has no endpoint; endpoint belongs to a local model. Nothing was changed.")
    effort = raw.get("effort")
    if effort not in (None, ""):
        allowed = TOOL_KINDS[kind].efforts
        if effort not in allowed:
            offered = f"Its levels are: {', '.join(allowed)}." if allowed else "This kind of tool has no effort setting."
            raise ConnectionInvalid(f"The effort {str(effort)[:30]!r} is not one this kind of tool offers. {offered} Nothing was changed.")
        out["effort"] = effort
    if raw.get("executable") not in (None, ""):
        out["executable"] = checked_executable(raw["executable"])
    return out


def checked_base_url(value: Any) -> str:
    """A hosted API's address: https, a host name (not an address), no user name, query or fragment; a trailing slash is dropped."""
    text = value.strip() if isinstance(value, str) else ""
    try:
        parts = urllib.parse.urlsplit(text)
        parts.port
    except ValueError:
        parts = None   # type: ignore[assignment]
    host = (parts.hostname or "") if parts is not None else ""
    if (parts is None or len(text) > 300 or any(ord(char) <= 32 or ord(char) == 127 for char in text) or parts.scheme != "https" or not DNS_HOST.fullmatch(host.lower()) or re.fullmatch(r"[0-9.]+", host)
            or parts.username is not None or parts.password is not None or parts.query or parts.fragment):
        raise ConnectionInvalid(f"The address {str(value)[:80]!r} is not allowed. A hosted API is reached at an https:// address with a host name and no user name, query or fragment "
                                "(examples: https://api.example.test/v1 for a chat-completions API, which adds /chat/completions to it; https://api.example.test for an API whose paths carry their own version). Nothing was changed.")
    return text.rstrip("/")


def base_host(base_url: str) -> str:
    return str(urllib.parse.urlsplit(base_url).hostname or "").lower()


STEP_PARAMS = ("expected_connection", "consented_host")        # FC-ASSIST-KEY AK2a (S4): what the person reviewed, carried by the steps that send something to a provider
_DIGEST = re.compile(r"[0-9a-f]{64}")


def step_params_problem(params: Mapping[str, Any]) -> str | None:
    """Why ``expected_connection`` (the digest ``admin.models.add`` returned) or ``consented_host`` (the host the person agreed to send to) is not usable, or None.  Both are optional."""
    digest = params.get("expected_connection")
    if digest is not None and (not isinstance(digest, str) or not _DIGEST.fullmatch(digest)):
        return "params.expected_connection must be the 64-character connection digest that adding the connection returned."
    host = params.get("consented_host")
    if host is not None and (not isinstance(host, str) or not DNS_HOST.fullmatch(host.strip().lower())):
        return "params.consented_host must be a host name, such as api.example.test."
    return None


def _hosted(raw: Mapping[str, Any], out: dict[str, Any]) -> dict[str, Any]:
    for name in ("endpoint_id", "executable"):
        if raw.get(name) not in (None, ""):
            raise ConnectionInvalid(f"A hosted API connection has no {name.replace('_id', '')}; that belongs to a {'local model' if name == 'endpoint_id' else 'agent command-line tool'}. Nothing was changed.")
    api = raw.get("api")
    if api not in HOSTED_APIS:
        raise ConnectionInvalid(f"The API {str(api)[:40]!r} is not one this controller speaks. The APIs are: {', '.join(HOSTED_APIS)}. Nothing was changed.")
    out["api"] = api
    out["base_url"] = checked_base_url(raw.get("base_url"))
    out["model"] = _text(raw.get("model"), "The model name", MODEL_NAME, "Use 1 to 100 of letters, digits and . _ : / -, starting with a letter or a digit, as the API spells the model.")
    out["key"] = _text(raw.get("key"), "The key name", KEY_NAME, "Name a stored key (see `forgecommand secrets list`), for example hosted-one.")
    effort = raw.get("effort")
    if effort not in (None, ""):
        allowed = HOSTED_APIS[api].efforts
        if effort not in allowed:
            offered = f"Its levels are: {', '.join(allowed)}." if allowed else "This API has no effort setting."
            raise ConnectionInvalid(f"The effort {str(effort)[:30]!r} is not one this API offers. {offered} Nothing was changed.")
        out["effort"] = effort
    return out


def canonical_connections(raw: Any) -> list[dict[str, Any]]:
    """The stored form of the ``models.connections`` setting: connections sorted by id, each valid, no id twice, at most ``MAX_CONNECTIONS``."""
    if not isinstance(raw, (list, tuple)):
        raise ConnectionInvalid("The model connections are a list. Add one with `forgecommand models add`. Nothing was changed.")
    if len(raw) > MAX_CONNECTIONS:
        raise ConnectionInvalid(f"At most {MAX_CONNECTIONS} model connections can be kept. Remove one you do not use (forgecommand models remove). Nothing was changed.")
    items = [canonical_connection(item) for item in raw]
    ids = [item["id"] for item in items]
    if len(set(ids)) != len(ids):
        duplicate = next(item for item in ids if ids.count(item) > 1)
        raise ConnectionInvalid(f"The connection id {duplicate!r} is used twice. Each connection has its own id. Nothing was changed.")
    items.sort(key=lambda item: item["id"])
    return items


def canonical_assignments(raw: Any) -> dict[str, list[str]]:
    """The stored form of ``jobs.assignments``: only jobs with entries, each an ordered list of at most ``MAX_LIST`` distinct connection ids."""
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise ConnectionInvalid("The job lists are a set of job names, each with a list of connection ids. Change them with `forgecommand jobs assign`. Nothing was changed.")
    out: dict[str, list[str]] = {}
    for job, entries in raw.items():
        if job not in JOBS:
            raise ConnectionInvalid(f"{str(job)[:40]!r} is not a job. The jobs are: {', '.join(JOBS)}. Nothing was changed.")
        if not isinstance(entries, (list, tuple)):
            raise ConnectionInvalid(f"The {job} list is an ordered list of connection ids. Nothing was changed.")
        if len(entries) > MAX_LIST:
            raise ConnectionInvalid(f"A job list holds at most {MAX_LIST} connections, so the {job} list is too long. Nothing was changed.")
        cleaned = [_text(item, "The connection id", CONNECTION_ID, "Name connections by their ids (forgecommand models list).") for item in entries]
        if len(set(cleaned)) != len(cleaned):
            raise ConnectionInvalid(f"The {job} list names a connection twice. Each connection appears at most once in a list. Nothing was changed.")
        if cleaned:
            out[job] = cleaned
    return {job: out[job] for job in JOBS if job in out}


def entries_of(assignments: Mapping[str, Any] | None, job: str) -> list[str]:
    return list((assignments or {}).get(job) or [])


def by_id(connections: list[dict[str, Any]] | None) -> dict[str, dict[str, Any]]:
    return {item["id"]: item for item in connections or []}


def is_cloud(connection: Mapping[str, Any]) -> bool:
    """A connection reaches a cloud route unless it is a local model.  An unknown kind counts as cloud (the stricter reading)."""
    return connection.get("kind") != LOCAL_MODEL


def jobs_using(assignments: Mapping[str, Any] | None, connection_id: str) -> list[str]:
    return [job for job in JOBS if connection_id in entries_of(assignments, job)]


def identity_text(connection: Mapping[str, Any]) -> str:
    """What the connection is, for comparing it with an executor's identity (a local model: its endpoint; a tool: the model name)."""
    return str(connection.get("endpoint_id") if connection.get("kind") == LOCAL_MODEL else connection.get("model"))


def key_users(connections: list[dict[str, Any]] | None, key: str) -> list[str]:
    """The ids of the connections that use a stored key."""
    return [item["id"] for item in connections or [] if item.get("kind") == HOSTED_KIND and item.get("key") == key]


def describe(connection: Mapping[str, Any], key_versions: Mapping[str, str | None] | None = None) -> str:
    """One plain line about a connection.  ``key_versions`` maps a stored key's name to its current version id, shown for a hosted API connection."""
    if connection.get("kind") == LOCAL_MODEL:
        return f"{connection['label']} ({connection['id']}): a local model, Fleet endpoint {connection['endpoint_id']}"
    effort = f", effort {connection['effort']}" if connection.get("effort") else ""
    if connection.get("kind") == HOSTED_KIND:
        version = (key_versions or {}).get(str(connection.get("key")))
        shown = f" (version {version})" if version else ""
        return (f"{connection['label']} ({connection['id']}): a hosted API ({connection.get('api')}) at {base_host(str(connection.get('base_url')))}, model {connection['model']}{effort}, "
                f"key `{connection.get('key')}`{shown}; a cloud route")
    program = f", program {connection['executable']}" if connection.get("executable") else ", program found on the controller's PATH"
    return f"{connection['label']} ({connection['id']}): an agent command-line tool ({connection['kind']}), model {connection['model']}{effort}{program}; a cloud route"


def short(connection_id: str, connections: Mapping[str, Mapping[str, Any]] | None = None) -> str:
    item = (connections or {}).get(connection_id)
    return f"{item['label']} ({connection_id})" if item else connection_id


def list_words(entries: list[str], job: str, connections: Mapping[str, Mapping[str, Any]] | None = None) -> str:
    if not entries:
        return f"nobody assigned. {LIST_EMPTY[job]}"
    return " → ".join(short(item, connections) for item in entries) + f", {LIST_END[job]}"


def words_connections(value: Any) -> str:
    items = value if isinstance(value, list) else []
    return "none" if not items else f"{len(items)} connection{'s' if len(items) != 1 else ''}: " + ", ".join(item.get("id", "?") for item in items)


def words_jobs(value: Any) -> str:
    assignments = value if isinstance(value, Mapping) else {}
    return "; ".join(f"{JOB_WORDS[job].lower()}: {list_words(entries_of(assignments, job), job)}" for job in JOBS)


def audit_summary(value: Any) -> Any:
    """What the audit trail keeps of these settings: ids and kinds, models and efforts, never a program path."""
    if isinstance(value, list):
        return [{name: item.get(name) for name in ("id", "kind", "endpoint_id", "model", "effort", "api", "base_url", "key") if item.get(name) is not None} for item in value]
    return value


def connection_change_lines(before: list[dict[str, Any]], after: list[dict[str, Any]]) -> list[str]:
    old, new = by_id(before), by_id(after)
    lines: list[str] = []
    for connection_id in sorted(set(old) | set(new)):
        if connection_id not in old:
            lines.append(f"Add the connection {describe(new[connection_id])}")
        elif connection_id not in new:
            lines.append(f"Remove the connection {short(connection_id, old)}")
        elif old[connection_id] != new[connection_id]:
            lines.extend([f"Change the connection {short(connection_id, old)}:", *now_and_after(describe(old[connection_id]), describe(new[connection_id]))])
    return lines


def now_and_after(now: str, after: str) -> list[str]:
    """R19: what is there now and what will be there after, each on a line of its own.  The arrow inside a job list means "then"; it never joins before and after."""
    return [f"  Now:   {now}", f"  After: {after}"]


def assignment_change_lines(before: Mapping[str, Any], after: Mapping[str, Any], connections: list[dict[str, Any]]) -> list[str]:
    known = by_id(connections)
    lines: list[str] = []
    for job in JOBS:
        if entries_of(before, job) != entries_of(after, job):
            lines.extend([f"{JOB_WORDS[job]}: the list changes.", *now_and_after(list_words(entries_of(before, job), job, known), list_words(entries_of(after, job), job, known))])
    return lines


def refusal_for_used(removed: list[str], assignments: Mapping[str, Any]) -> str | None:
    """Why connections cannot be removed while a job list uses them, naming the jobs and the command that frees them."""
    for connection_id in removed:
        using = jobs_using(assignments, connection_id)
        if using:
            names = " and ".join(job.replace("_", " ") for job in using)
            first = using[0]
            return (f"The connection {connection_id!r} is used by the {names} list{'s' if len(using) > 1 else ''}, so it cannot be removed. Take it out of "
                    f"{'those lists' if len(using) > 1 else 'that list'} first, for example: forgecommand jobs assign {first} (naming the connections to keep). Nothing was changed.")
    return None


def refusal_for_unknown(assignments: Mapping[str, Any], connections: list[dict[str, Any]]) -> str | None:
    known = by_id(connections)
    for job in JOBS:
        for entry in entries_of(assignments, job):
            if entry not in known:
                return (f"The {job.replace('_', ' ')} list names {entry!r}, which is not a model connection. Add it first (forgecommand models add) "
                        f"or choose one from `forgecommand models list`. Nothing was changed.")
    return None
