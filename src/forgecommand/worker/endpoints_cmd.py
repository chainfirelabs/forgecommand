"""``forgecommand-worker endpoint list|add|remove``: record, in this worker's configuration, the model endpoints the machine uses, as a plan and then a confirmed, backed-up, verified change.

``list`` only reads.  ``add`` and ``remove`` first show the endpoints before and after and the plan's digest and change nothing (exit 4); with the matching digest they keep a verified
copy of the configuration in a record folder, replace the configuration in one step, read it back with the worker's own checks, and put the copy back if anything fails.  ``add`` also
checks that the model server answers at its address and lists the served model.  Not covered here: an endpoint's ``identity_sources`` and its two ``supports_*`` flags; endpoints that
have them keep them untouched, and a new endpoint is recorded without them.
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import stat
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from ..file_names import create_person_path, moment_text
from .config import CONFIG_NAME, MAX_ENDPOINTS, ConfigurationError, WorkerEndpoint, config_from_body, load_config
from .front import _digest, _read_raw, _restore, _sha
from .setup import _NoRedirect

RECORDS_FOLDER = "endpoint-change-records"
EXIT_CONFIRMATION_REQUIRED = 4
IDENTITY_HINT = ("The model identity is the name this controller knows the model by. On the controller, `forgecommand capabilities` shows it after \"model\" on each line; "
                 "copy it exactly, because a machine's endpoint is used only when its model identity equals one of the controller's.")
ModelFetcher = Callable[[str], list[str]]
VerifyConfig = Callable[[Path], Any]


def fetch_model_ids(url: str) -> list[str]:
    """The model ids ``GET <url>/models`` lists: no proxy, no redirect, a short wait, a bounded read.  Anything else raises (OSError or ValueError)."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(url.rstrip("/") + "/models", timeout=5) as response:
            if response.status != 200:
                raise OSError(f"HTTP {response.status}")
            body = json.loads(response.read(1_000_000).decode("utf-8"))
    except urllib.error.URLError as exc:
        raise OSError(str(exc.reason)) from exc
    data = body.get("data") if isinstance(body, dict) else None
    if not isinstance(data, list):
        raise ValueError("the answer is not a model list")
    return [item["id"] for item in data if isinstance(item, dict) and isinstance(item.get("id"), str)]


def _check_url(url: str) -> None:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ConfigurationError(f"The endpoint address {url!r} must look like http://model-server-1.example.test:8000/v1. It matters because the worker asks that address for its model list. "
                                 "Run this again with the full address.")


def _short(text: object) -> str:
    return " ".join(str(text).split())[:160]


def _entry_line(item: dict[str, Any]) -> str:
    return (f"{item['name']}: {item['url']} (model identity {item['model_identity']}, served as {item['served_model_id']}, context {item.get('context_capacity', 65536)}, "
            f"max output {item.get('max_output_tokens', 8192)})")


def make_plan(root: Path, args: argparse.Namespace, *, fetch: ModelFetcher = fetch_model_ids) -> tuple[dict[str, Any], Path, bytes, dict[str, Any], dict[str, Any]]:
    """Returns ``(plan, path, data, body, new_body)``; refuses with a reason (nothing is written)."""
    path, data, body = _read_raw(root)
    config_from_body(root, path, body)          # the present configuration must itself be sound
    existing = [dict(item) for item in body.get("endpoints", [])]
    names = [str(item["name"]) for item in existing]
    new_body = dict(body)
    if args.endpoint_command == "add":
        entry: dict[str, Any] = {"name": args.name, "url": args.url, "model_identity": args.model_identity, "served_model_id": args.served_model_id}
        if args.context_capacity is not None:
            entry["context_capacity"] = args.context_capacity
        if args.max_output_tokens is not None:
            entry["max_output_tokens"] = args.max_output_tokens
        try:
            WorkerEndpoint.from_object(entry)
        except ConfigurationError as exc:
            raise ConfigurationError(f"{exc}. Nothing was changed. " + IDENTITY_HINT if "model_identity" in str(exc) else f"{exc}. Nothing was changed. Fix that value and run this again.") from exc
        _check_url(args.url)
        if args.name in names:
            raise ConfigurationError(f"This worker already has an endpoint called {args.name}, so nothing was changed. To replace it, remove it first "
                                     f"(forgecommand-worker endpoint remove {args.name}, then confirm), then add it again.")
        if len(existing) >= MAX_ENDPOINTS:
            raise ConfigurationError(f"{path} already lists {MAX_ENDPOINTS} endpoints, the most a worker records, so nothing was changed. Remove one you no longer use "
                                     "(forgecommand-worker endpoint list shows them, endpoint remove NAME removes one).")
        try:
            served = fetch(args.url)
        except (OSError, ValueError) as exc:
            raise ConfigurationError(f"The model server at {args.url} did not answer with a model list ({_short(exc)}). It matters because an endpoint that does not answer would be recorded "
                                     "but never usable. Start the model server (or correct the address), check this machine can reach it, then run this again. Nothing was changed.") from exc
        if args.served_model_id not in served:
            listed = ", ".join(served[:8]) or "no models"
            raise ConfigurationError(f"The model server at {args.url} answered but does not list {args.served_model_id!r} (it lists: {listed}). It matters because the agent would ask "
                                     "for a model the server does not have. Use the served model id exactly as the server lists it, then run this again. Nothing was changed.")
        new_body["endpoints"] = [*existing, entry]
        plan_entry: dict[str, Any] | None = entry
    else:
        if args.name not in names:
            raise ConfigurationError(f"This worker has no endpoint called {args.name}, so nothing was changed. It records: {', '.join(names) or 'none'} "
                                     "(forgecommand-worker endpoint list shows them).")
        plan_entry = next(item for item in existing if item["name"] == args.name)
        new_body["endpoints"] = [item for item in existing if item["name"] != args.name]
    config_from_body(root, path, new_body)      # the result must pass the worker's own checks
    plan = {"action": args.endpoint_command, "name": args.name, "endpoint": plan_entry, "before_endpoints": [item["name"] for item in existing],
            "after_endpoints": [item["name"] for item in new_body["endpoints"]], "before_sha256": _sha(data)}
    return plan, path, data, body, new_body


def apply_change(root: Path, plan: dict[str, Any], path: Path, new_body: dict[str, Any], *, now: datetime | None = None, verify: VerifyConfig = load_config) -> Path:
    mode = stat.S_IMODE(path.stat().st_mode)
    new_data = (json.dumps(new_body, indent=2, sort_keys=True) + "\n").encode("utf-8")
    records = root / RECORDS_FOLDER
    records.mkdir(mode=0o700, exist_ok=True)
    folder = create_person_path(records, "endpoint-change", now, folder=True)
    backup = folder / CONFIG_NAME
    shutil.copyfile(path, backup)
    if _sha(backup.read_bytes()) != plan["before_sha256"]:
        raise ConfigurationError(f"The backup copy in {folder} did not match the configuration, so nothing was changed. Check that the disk has room, then run this again.")
    (folder / "record.json").write_text(json.dumps({"action": plan["action"], "name": plan["name"], "before_sha256": plan["before_sha256"], "after_sha256": _sha(new_data),
                                                    "time": moment_text(now or datetime.now().astimezone()), "before_endpoints": plan["before_endpoints"],
                                                    "after_endpoints": plan["after_endpoints"]}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    descriptor, temporary = tempfile.mkstemp(prefix=".worker-", dir=root)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(new_data)
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    try:
        verify(root)
    except Exception as exc:
        _restore(path, backup, mode)
        raise ConfigurationError(f"The new configuration did not pass the worker's checks ({_short(exc)}), so the previous one was put back. Nothing was changed. The copy is in {folder}.") from exc
    return folder


def _confirm_command(root: Path, args: argparse.Namespace, digest: str) -> str:
    words = ["forgecommand-worker", "--root", str(root), "endpoint", args.endpoint_command, args.name]
    if args.endpoint_command == "add":
        words += ["--url", args.url, "--model-identity", args.model_identity, "--served-model-id", args.served_model_id]
        if args.context_capacity is not None:
            words += ["--context-capacity", str(args.context_capacity)]
        if args.max_output_tokens is not None:
            words += ["--max-output-tokens", str(args.max_output_tokens)]
    return " ".join(shlex.quote(word) for word in [*words, "--confirm", digest])


def run_list(args: argparse.Namespace, *, say: Callable[[str], None] | None = None) -> int:
    root = Path(args.root).expanduser().resolve()
    config = load_config(root)
    items = [{**item.public(), "name": item.name} for item in config.endpoints]
    if say is None:
        say = print
    if args.json:
        say(json.dumps({"endpoints": items}, indent=2, sort_keys=True))
    elif not items:
        say(f"This worker records no model endpoints ({config.path}). Add one: forgecommand-worker endpoint add NAME --url URL --model-identity ID --served-model-id ID")
    else:
        say(f"{len(items)} model endpoint(s) in {config.path}:")
        for item in items:
            say("  " + _entry_line(item))
    return 0


def run_change(args: argparse.Namespace, *, fetch: ModelFetcher = fetch_model_ids, now: datetime | None = None, verify: VerifyConfig = load_config,
               euid: Callable[[], int] = os.geteuid, say: Callable[[str], None] | None = None) -> int:
    if euid() == 0:
        raise ConfigurationError("This was not started: it is running as root. It matters because the worker's files must belong to the account that runs the worker; as root this would "
                                 "make worker.json belong to root. Nothing was changed. Run it again as that ordinary account.")
    root = Path(args.root).expanduser().resolve()
    plan, path, _data, _body, new_body = make_plan(root, args, fetch=fetch)
    digest = _digest(plan)
    verb = "adds" if args.endpoint_command == "add" else "removes"
    out: list[str] = []
    result: dict[str, Any] = {"action": args.endpoint_command, "name": args.name, "before_endpoints": plan["before_endpoints"], "after_endpoints": plan["after_endpoints"], "digest": digest}
    if not args.confirm:
        out += [f"Plan: this {verb} the endpoint {args.name}. Nothing was written.",
                f"  before: {', '.join(plan['before_endpoints']) or 'no endpoints'}", f"  after:  {', '.join(plan['after_endpoints']) or 'no endpoints'}"]
        if plan["endpoint"] is not None:
            out.append("  endpoint: " + _entry_line(plan["endpoint"]))
        out.append(f"To carry it out, run: {_confirm_command(root, args, digest)}")
        result["changed"] = False
        code = EXIT_CONFIRMATION_REQUIRED
    elif args.confirm != digest:
        raise ConfigurationError("That digest is not for the present plan: the configuration or the request changed since it was shown. Nothing was written. Run the command again without "
                                 "--confirm to see the new plan and its digest.")
    else:
        folder = apply_change(root, plan, path, new_body, now=now, verify=verify)
        out += [f"The endpoint {args.name} is {'added' if args.endpoint_command == 'add' else 'removed'}. A copy of the previous configuration is in {folder}.",
                "What to do next: the worker reports its endpoints after it restarts. Restart the worker service. On the controller, `forgecommand capabilities` and `forgecommand machine pending` show what it reports."]
        result.update(changed=True, record=str(folder))
        code = 0
    if say is not None:
        for line in out:
            say(line)
    else:
        print(json.dumps(result, indent=2, sort_keys=True) if args.json else "\n".join(out))
    return code


def run_endpoint(args: argparse.Namespace) -> int:
    return run_list(args) if args.endpoint_command == "list" else run_change(args)


def add_parser(sub: Any) -> None:
    endpoint = sub.add_parser("endpoint", help="list, add or remove the model endpoints this worker records in worker.json: add and remove show a plan and its digest first and change nothing until --confirm")
    verbs = endpoint.add_subparsers(dest="endpoint_command", required=True)
    listing = verbs.add_parser("list", help="show the recorded endpoints")
    listing.add_argument("--json", action="store_true")
    add = verbs.add_parser("add", help="record one model endpoint (the model server must answer and list the served model); shows the plan and exits 4 until --confirm DIGEST",
                           description="Record a model endpoint. " + IDENTITY_HINT + " Endpoint identity_sources and the supports_* flags are not set by this command.")
    add.add_argument("name", help="the endpoint's name on this machine (letters, digits and . _ : @ -)")
    add.add_argument("--url", required=True, help="the model server's address, for example http://model-server-1.example.test:8000/v1")
    add.add_argument("--model-identity", required=True, help="the model identity as the controller knows it (see `forgecommand capabilities` on the controller, after \"model\")")
    add.add_argument("--served-model-id", required=True, help="the model id the server lists at <url>/models")
    add.add_argument("--context-capacity", type=int, help="context size in tokens (default 65536)")
    add.add_argument("--max-output-tokens", type=int, help="most tokens one answer may have (default 8192)")
    remove = verbs.add_parser("remove", help="stop recording one endpoint; shows the plan and exits 4 until --confirm DIGEST")
    remove.add_argument("name")
    for item in (add, remove):
        item.add_argument("--confirm", metavar="DIGEST", help="carry out the plan with exactly this digest (it is built again first, and refused if it differs)")
        item.add_argument("--json", action="store_true")
