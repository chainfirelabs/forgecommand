"""``forgecommand-worker front``: set or clear the TLS front address in this worker's configuration, as a plan and then a confirmed, backed-up, verified change.

Without ``--confirm`` it only shows the before and after and the plan's digest.  With the matching digest it keeps a verified copy of the configuration in a record folder, replaces the
configuration in one step, reads it back with the worker's own checks, and puts the copy back if anything fails.  It works when the present front address is itself invalid (that is
what it is for); every other setting must still pass the worker's checks.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import tempfile
import urllib.parse
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from ..file_names import create_person_path, moment_text
from .config import CONFIG_NAME, ConfigurationError, WorkerConfig, config_from_body, load_config, validate_front_address
from .setup import PairCheck, bind_pair

RECORDS_FOLDER = "front-change-records"
VerifyConfig = Callable[[Path], WorkerConfig]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _digest(plan: dict[str, Any]) -> str:
    return _sha(json.dumps(plan, sort_keys=True).encode("utf-8"))


def _read_raw(root: Path) -> tuple[Path, bytes, dict[str, Any]]:
    path = root / CONFIG_NAME
    if not path.is_file():
        raise ConfigurationError("This worker has no configuration yet, so there is no front to change. Run `forgecommand-worker setup` first.")
    data = path.read_bytes()
    try:
        body = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigurationError(f"The worker's configuration at {path} cannot be read as JSON, so the front was not changed. Run `forgecommand-worker setup` again to make a fresh one.") from exc
    if not isinstance(body, dict):
        raise ConfigurationError(f"The worker's configuration at {path} is not a JSON object, so the front was not changed. Run `forgecommand-worker setup` again to make a fresh one.")
    return path, data, body


def make_plan(root: Path, *, set_address: str | None, pair: PairCheck = bind_pair) -> tuple[dict[str, Any], Path, bytes, dict[str, Any]]:
    path, data, body = _read_raw(root)
    rest = {key: value for key, value in body.items() if key != "front_address"}
    config_from_body(root, path, rest)         # every other setting must be sound (a refusal names it)
    before = body.get("front_address")
    after: str | None = None
    if set_address is not None:
        after = validate_front_address(set_address)
        endpoints = rest.get("endpoints") or []
        port = urllib.parse.urlsplit(str(endpoints[0].get("url", ""))).port if endpoints else None
        if port is None:
            raise ConfigurationError("A TLS front needs a model endpoint to pass connections to, and this worker records none. `forgecommand-worker setup` records one; run it first.")
        try:
            pair(after, port)
        except OSError as exc:
            raise ConfigurationError(f"{after} port {port} cannot be used by a TLS front on this machine ({' '.join(str(exc).split())[:120]}). Another process may hold it, or the address "
                                     "is not this machine's own; check with `ip -brief address`, stop an old forwarder if there is one, then run this again. Nothing was changed.") from exc
    plan = {"before_front_address": before, "after_front_address": after, "before_sha256": _sha(data)}
    return plan, path, data, body


def _restore(path: Path, backup: Path, mode: int) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix=".worker-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(backup.read_bytes())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def apply_plan(root: Path, plan: dict[str, Any], path: Path, data: bytes, body: dict[str, Any], *, now: datetime | None = None, verify: VerifyConfig = load_config) -> Path:
    mode = stat.S_IMODE(path.stat().st_mode)
    new_body = {key: value for key, value in body.items() if key != "front_address"}
    if plan["after_front_address"] is not None:
        new_body["front_address"] = plan["after_front_address"]
    new_data = (json.dumps(new_body, indent=2, sort_keys=True) + "\n").encode("utf-8")
    records = root / RECORDS_FOLDER
    records.mkdir(mode=0o700, exist_ok=True)
    folder = create_person_path(records, "front-change", now, folder=True)
    backup = folder / CONFIG_NAME
    shutil.copyfile(path, backup)
    if _sha(backup.read_bytes()) != plan["before_sha256"]:
        raise ConfigurationError(f"The backup copy in {folder} did not match the configuration, so nothing was changed. Check that the disk has room, then run this again.")
    (folder / "record.json").write_text(json.dumps({"before_sha256": plan["before_sha256"], "after_sha256": _sha(new_data), "time": moment_text(now or datetime.now().astimezone()),
                                                    "before_front_address": plan["before_front_address"], "after_front_address": plan["after_front_address"]}, indent=2, sort_keys=True) + "\n",
                                        encoding="utf-8")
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
        raise ConfigurationError(f"The new configuration did not pass the worker's checks ({' '.join(str(exc).split())[:160]}), so the previous one was put back. Nothing was changed. "
                                 f"The copy is in {folder}.") from exc
    return folder


def run_front(args: argparse.Namespace, *, pair: PairCheck = bind_pair, now: datetime | None = None, verify: VerifyConfig = load_config,
              say: Callable[[str], None] | None = None) -> int:
    root = Path(args.root).expanduser().resolve()
    out: list[str] = []
    plan, path, data, body = make_plan(root, set_address=args.set_address, pair=pair)
    before, after = plan["before_front_address"], plan["after_front_address"]
    shown = lambda value: "off" if value is None else f"on at {value}"  # noqa: E731
    digest = _digest(plan)
    result: dict[str, Any] = {"before_front_address": before, "after_front_address": after, "digest": digest}
    if before == after and (before is not None or "front_address" not in body):
        out.append(f"The TLS front is already {shown(after)}, so nothing was written.")
        result["changed"] = False
    elif not args.confirm:
        out += [f"Plan: the TLS front changes from {shown(before)} to {shown(after)}. Nothing was written.",
                f"To carry it out, run: forgecommand-worker --root {root} front {'--clear' if after is None else '--set ' + after} --confirm {digest}"]
        result["changed"] = False
    elif args.confirm != digest:
        raise ConfigurationError("That digest is not for the present plan: the configuration or the request changed since it was shown. Nothing was written. Run the command again without "
                                 "--confirm to see the new plan and its digest.")
    else:
        folder = apply_plan(root, plan, path, data, body, now=now, verify=verify)
        out += [f"The TLS front is now {shown(after)} (it was {shown(before)}). A copy of the previous configuration is in {folder}.",
                "What to do next: the TLS front changes after the worker restarts. Restart the worker service."]
        result.update(changed=True, record=str(folder))
    if say is not None:
        for line in out:
            say(line)
    else:
        print(json.dumps(result, indent=2, sort_keys=True) if args.json else "\n".join(out))
    return 0
