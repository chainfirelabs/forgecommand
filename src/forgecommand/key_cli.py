"""``forgecommand secrets ...`` (Stage 17b.2, D-027, D-038, D-040): the stored keys of hosted API connections.

* ``secrets list`` and ``secrets show NAME``: every key's name, source, hosts, status, version, stated expiry and users.  A value is never shown.
* ``secrets add NAME --source S --host H ...``: a key.  The value is typed with hidden input at a terminal, or piped in for automation; it is **never an argument** (an argument shows in
  process lists and shell history).  A ``systemd`` key takes no value: the controller reads the credential of its service.
* ``secrets rotate NAME``: the new value is stored as pending, proved with one small call per connection that uses the key, and only then switched in.  A failed proof changes nothing.
  Changing ``--host`` needs the value entered again.  An SSH key's new value is read from ``--key-file PATH`` or piped in (never both), as with ``secrets add``.
* ``secrets remove NAME``: refused while a connection uses the key.
* ``secrets test NAME``: read the key now and ask each connection's provider for its model list (no prompt).
* ``secrets store show|set|clear|test``: the key store (an OpenBao/Vault-compatible server, reached with AppRole) that keys may be read from.

Workstation only, never through the network.  A key read from a systemd credential can be read only by the running controller, which is given the credential; those operations are sent
to it through its control socket.  Each change is shown and asked y/N (``--yes`` in a script).
"""
from __future__ import annotations

import argparse
import getpass
import io
import json
import os
import select
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .errors import ConductorError
from .key_rules import canonical_openbao, openbao_host
from .key_service import KeyService, KeyUsersUnknown
from .key_store import SOURCES, KeyInvalid, RotationFailed, StoredKeyError
from .settings_store import KEYS_OPENBAO, SettingsError, SettingsStore


def _open(args: argparse.Namespace, verb: str, *, reading: bool) -> tuple[Any, Any, str]:
    from . import jobs_cli
    return jobs_cli._open(args, "secrets", verb, reading=reading)


def _service(settings: Any, database: Any) -> KeyService:
    return KeyService(database, state_dir=Path(settings.database).parent)


def read_value(prompt: str) -> str | None:
    """The key's value: hidden input at a terminal, or whatever is piped in (one trailing line break is dropped by the key rules).  Never an argument.  Nothing typed is ``None``."""
    if sys.stdin is not None and sys.stdin.isatty():
        text = getpass.getpass(prompt)
    else:
        text = sys.stdin.read(8192) if sys.stdin is not None else ""
    return text if text.strip("\r\n") else None


def _piped_text() -> bool:
    """Whether text is waiting on a piped standard input (a terminal, an empty input and a pipe with nothing ready say no; nothing waits for a writer)."""
    stream = sys.stdin
    if stream is None or stream.isatty():
        return False
    try:
        descriptor = stream.fileno()
    except (OSError, ValueError, io.UnsupportedOperation):
        return bool(stream.read(64).strip())      # (an in-memory input: reading it never waits)
    try:
        ready, _, _ = select.select([descriptor], [], [], 0)
    except (OSError, ValueError):
        return False
    return bool(ready) and bool(os.read(descriptor, 64).strip())


def read_ssh_key(path: str | None, name: str) -> str | None:
    """An SSH key's text: from the file named, or piped in (the OpenSSH private key file; a terminal cannot be asked for several lines).  Never an argument and never shown."""
    if path:
        if _piped_text():
            raise KeyInvalid("Give the key one way: name its file with --key-file PATH, or pipe it in, not both. Nothing was changed.")
        target = Path(path).expanduser()
        try:
            with open(target, encoding="utf-8") as handle:
                text = handle.read(8193)
        except (OSError, UnicodeDecodeError) as exc:
            raise KeyInvalid(f"The key file {str(path)[:100]!r} could not be read ({type(exc).__name__}). Nothing was changed.") from None
        if len(text) > 8192:
            raise KeyInvalid("That file is larger than an SSH key. Nothing was changed.")
        return text
    if sys.stdin is not None and sys.stdin.isatty():
        raise KeyInvalid(f"An SSH key has several lines, so it is not typed: name its file with --key-file PATH, or pipe it in (for example: forgecommand secrets add {name} --purpose ssh --source encrypted "
                         "--host ssh.example.test < path/to/key). Nothing was changed.")
    text = sys.stdin.read(8193) if sys.stdin is not None else ""
    return text if text.strip() else None


def _needs_controller(service: KeyService, source: str, name: str | None) -> bool:
    """Whether the operation must run inside the running controller: it reads a systemd credential (the key's own, or one the key store logs in with), which only the service is given."""
    if source == "systemd":
        return True
    config = service.settings.current().keys_openbao
    if source == "openbao" and config:
        sources = [service.store.get(str(config[field])) for field in ("role_id_key", "secret_id_key")]
        return any(item is not None and item.source == "systemd" for item in sources)
    if name is not None and config and name in {config.get("role_id_key"), config.get("secret_id_key")}:
        sources = [service.store.get(str(config[field])) for field in ("role_id_key", "secret_id_key")]
        return any(item is not None and item.source == "systemd" for item in sources)
    return False


def _in_controller(state_dir: Path, payload: dict[str, Any]) -> dict[str, Any] | None:
    """Ask the running controller (through its control socket) to do one key operation with its own credentials; ``None`` when no controller of this user is running.  Anything the
    controller answers other than a report is a plain refusal."""
    import http.client
    import socket as _socket
    from . import cli
    from .service import KEYS_CONTROL_PATH, read_control_socket_record
    path = read_control_socket_record(state_dir)
    if path is None:
        return None

    class Connection(http.client.HTTPConnection):
        def connect(self) -> None:
            self.sock = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
            self.sock.settimeout(120)
            self.sock.connect(path)
    connection = Connection("localhost", timeout=120)
    try:
        body = json.dumps(payload).encode("utf-8")
        connection.request("POST", KEYS_CONTROL_PATH, body=body, headers={"Content-Type": "application/json", "Content-Length": str(len(body))})
        response = connection.getresponse()
        answer = json.loads(response.read().decode("utf-8"))
    except (OSError, ValueError, http.client.HTTPException):
        return None
    finally:
        connection.close()
    if response.status != 200 or not isinstance(answer, dict) or "result" not in answer:
        message = answer.get("message", "The running controller refused the request.") if isinstance(answer, dict) else "The running controller did not answer in words."
        raise cli._CliRefusal("SECRETS_REFUSED", str(message))
    return answer["result"]


def _no_controller(name: str | None) -> Exception:
    from . import cli
    what = f"`{name}`" if name else "this key"
    return cli._CliRefusal("SECRETS_NEEDS_CONTROLLER", f"The value of {what} is read from a systemd credential (or the key store it uses logs in with one), and only the running controller is given those, "
                           "and none is running (or it was started without --control-socket). Start the controller with a control socket, then run this command again. Nothing was changed.")


def _declined() -> dict[str, Any]:
    return {"status": "DECLINED", "message": "You did not answer yes, so nothing was changed."}


def run_secrets(args: argparse.Namespace) -> int:
    from . import cli
    verb = args.secrets_command
    if verb == "store":
        return _run_store(args)
    try:
        settings, database, actor = _open(args, verb, reading=verb in {"list", "show"})
        service = _service(settings, database)
        state_dir = Path(settings.database).parent
        actor = actor or "workstation"
        if verb == "list":
            cli.emit(service.overview())
            return 0
        if verb == "show":
            cli.emit(service.show(args.name))
            return 0
        if verb == "remove":
            info = service.store.require(args.name)
            try:
                users = service.users(args.name, strict=True)
            except KeyUsersUnknown as exc:
                return cli._refuse("SECRETS_USERS_UNKNOWN", str(exc))
            if users:
                return cli._refuse("SECRETS_IN_USE", f"The stored key `{args.name}` is used by {', '.join(users)}, so it was not removed. Move {'it' if len(users) == 1 else 'them'} to another key or remove "
                                   f"{'it' if len(users) == 1 else 'them'} first, then run: forgecommand secrets remove {args.name}. Nothing was changed.")
            if not cli._confirm_account_change(args, [f"Remove the stored key `{args.name}` ({info.source}; hosts {', '.join(info.hosts)}). Its value is wiped from this database; nothing uses it."],
                                               "Remove it?", subject="Removing a stored key"):
                cli.emit(_declined())
                return 0
            cli.emit(service.remove(args.name, actor=actor))
            return 0
        if verb == "test":
            info = service.store.require(args.name)
            if _needs_controller(service, info.source, args.name):
                report = _in_controller(state_dir, {"action": "test", "name": args.name})
                if report is None:
                    raise _no_controller(args.name)
            else:
                report = service.test(args.name, actor=actor)
            cli.emit(report)
            return 0 if report.get("ok", True) else 1
        if verb == "add":
            return _add(args, cli, service, state_dir, actor)
        return _rotate(args, cli, service, state_dir, actor)
    except cli._CliRefusal as exc:
        return cli._refuse(exc.code, exc)
    except RotationFailed as exc:
        cli.emit({"status": "FAILED", "name": args.name, "message": str(exc), "failures": exc.failures})
        return 1
    except (StoredKeyError, SettingsError) as exc:
        return cli._refuse("SECRETS_REFUSED", str(exc))
    except (ConductorError, OSError, ValueError) as exc:
        return cli._refuse(cli._error_code(exc), str(exc))


def _add(args: argparse.Namespace, cli: Any, service: KeyService, state_dir: Path, actor: str) -> int:
    source = args.source
    ref = None
    if source == "openbao":
        if not (args.mount and args.path and args.field):
            raise KeyInvalid("A key kept in the key store is named by --mount, --path and --field (example: --mount secret --path forgecommand/hosted-one --field value). Nothing was changed.")
        ref = {"mount": args.mount, "path": args.path, "field": args.field}
    elif args.mount or args.path or args.field:
        raise KeyInvalid("--mount, --path and --field are for a key kept in the key store (--source openbao). Nothing was changed.")
    value: str | None = None
    purpose = args.purpose
    if args.key_file and purpose != "ssh":
        raise KeyInvalid("--key-file is for an SSH key (--purpose ssh). Nothing was changed.")
    if source == "encrypted" or (source == "openbao" and args.enter_value):
        value = read_ssh_key(args.key_file, args.name) if purpose == "ssh" else read_value(f"Value of the key `{args.name}` (it is not shown): ")
    elif args.enter_value:
        raise KeyInvalid("A systemd key is not typed: put its value in the service's credential. Nothing was changed.")
    hosts = args.host or []
    words = [f"Add the stored {'SSH key (it signs in to a machine; it is never used as an API key)' if purpose == 'ssh' else 'key'} `{args.name}`: source {source}{'' if ref is None else ' (' + ref['mount'] + '/' + ref['path'] + ', field ' + ref['field'] + ')'}.",
             f"It may be {'used with' if purpose == 'ssh' else 'sent only to'}: {', '.join(hosts) or '(no host given)'}.",
             f"Stated expiry: {args.expires or 'none'}. The value is {'stored encrypted in this database' if source == 'encrypted' else 'read fresh at every use from the ' + ('systemd credential forgecommand-key-' + args.name if source == 'systemd' else 'key store')}, and is never shown again."]
    from .key_store import checked_hosts, checked_name
    checked_name(args.name)
    checked_hosts(hosts, purpose)
    if not cli._confirm_account_change(args, words, "Add it?", subject="Adding a stored key"):
        cli.emit(_declined())
        return 0
    payload = {"action": "add", "name": args.name, "source": source, "hosts": hosts, "expires_on": args.expires, "source_ref": ref, "value": value, "purpose": purpose}
    if _needs_controller(service, source, args.name):
        report = _in_controller(state_dir, payload)
        if report is None:
            raise _no_controller(args.name)
    else:
        report = service.add(args.name, source=source, hosts=hosts, expires_on=args.expires, source_ref=ref, value=value, actor=actor, entered_via="command-line", presence="workstation", purpose=purpose)
    cli.emit(report)
    return 0


def _rotate(args: argparse.Namespace, cli: Any, service: KeyService, state_dir: Path, actor: str) -> int:
    info = service.store.require(args.name)
    value: str | None = None
    if args.key_file and info.purpose != "ssh":
        raise KeyInvalid("--key-file is for an SSH key (--purpose ssh). Nothing was changed.")
    if args.key_file and not (info.source == "encrypted" or (info.source == "openbao" and args.enter_value)):
        raise KeyInvalid("--key-file gives a new value, and this key's value is not entered here" + (" (add --enter-value to write it to the key store)" if info.source == "openbao" else "")
                         + ". Nothing was changed.")
    if args.key_file:
        value = read_ssh_key(args.key_file, args.name)
    elif info.source == "encrypted" or (info.source == "openbao" and args.enter_value):
        value = read_value(f"New value of the key `{args.name}` (it is not shown): ")
    elif args.enter_value:
        raise KeyInvalid("A systemd key is not typed: replace the service's credential, restart the service, then run this command. Nothing was changed.")
    users = service.users(args.name)
    words = [f"Rotate the stored key `{args.name}` ({info.source}). The new value is checked with one small call (the provider's model list, no prompt) for each of: "
             f"{', '.join(users) or 'nothing yet (no connection uses it)'}.",
             "Only if every check passes does the controller switch to it and retire the old one. If any fails, nothing changes."]
    if args.host:
        words.append(f"Its hosts become: {', '.join(args.host)} (now {', '.join(info.hosts)}).")
    if not cli._confirm_account_change(args, words, "Rotate it?", subject="Rotating a stored key"):
        cli.emit(_declined())
        return 0
    expiry = "unchanged" if not args.expires else None if args.expires.strip().lower() == "none" else args.expires       # "--expires none" clears the stated expiry
    payload = {"action": "rotate", "name": args.name, "value": value, "hosts": args.host or None, "expires_on": expiry}
    if _needs_controller(service, info.source, args.name):
        report = _in_controller(state_dir, payload)
        if report is None:
            raise _no_controller(args.name)
    else:
        report = service.rotate(args.name, value=value, hosts=args.host or None, expires_on=payload["expires_on"], actor=actor, entered_via="command-line", presence="workstation")
    cli.emit(report)
    return 0


# ================================================================================================================ secrets store
def _run_store(args: argparse.Namespace) -> int:
    from . import cli
    verb = args.store_command
    try:
        settings, database, actor = _open(args, verb, reading=verb in {"show", "test"})
        service = _service(settings, database)
        store = SettingsStore(database)
        record = store.current()
        if verb == "show":
            cli.emit({"store": record.keys_openbao, "settings_version": record.version, "readable": record.readable, "problem": record.problem,
                      "admin_entry": record.keys_admin_entry})
            return 0
        state_dir = Path(settings.database).parent
        if verb == "test":
            config = record.keys_openbao
            if not config:
                return cli._refuse("SECRETS_STORE_NOT_SET", "No key store is set up, so there is nothing to test. Set one up: forgecommand secrets store set --address https://bao.example.test:8200 "
                                   "--role-id-key store-role --secret-id-key store-secret")
            if _needs_controller_for_store(service, config):
                report = _in_controller(state_dir, {"action": "store-test"})
                if report is None:
                    raise _no_controller(None)
            else:
                report = store_test(service, config)
            cli.emit(report)
            return 0 if report["ok"] else 1
        if verb == "clear":
            if not record.keys_openbao:
                cli.emit({"status": "UNCHANGED", "notes": ["No key store is set up; nothing would change."]})
                return 0
            used = [item.name for item in service.store.all() if item.source == "openbao"]
            if used:
                return cli._refuse("SECRETS_IN_USE", f"The keys {', '.join('`' + name + '`' for name in used)} are read from the key store, so it was not removed. Remove them or move them first "
                                   f"(forgecommand secrets remove {used[0]}). Nothing was changed.")
            updates = {KEYS_OPENBAO: None}
        else:
            current = dict(record.keys_openbao or {})
            given = {"address": args.address, "ca_file": args.ca_file, "approle_mount": args.approle_mount, "role_id_key": args.role_id_key, "secret_id_key": args.secret_id_key}
            merged = {**current, **{key: value for key, value in given.items() if value is not None}}
            updates = {KEYS_OPENBAO: canonical_openbao(merged)}
            if args.ca_file:
                Path(settings.database).parent.joinpath("keys").mkdir(mode=0o700, exist_ok=True)
        plan = store.plan(updates)
        if plan.blocked is not None:
            return cli._refuse("SECRETS_REFUSED", plan.blocked)
        if not plan.changed:
            cli.emit({"status": "UNCHANGED", "notes": ["The key store is already set up this way; nothing would change."]})
            return 0
        if not cli._confirm_account_change(args, [*plan.lines, *plan.notes], "Make this change?", subject="Changing the key store"):
            cli.emit(_declined())
            return 0
        done = store.change(updates, based_on=plan.based_on, actor=actor, reason=args.reason, may_remove_lock=True)
        from . import openbao
        openbao.forget_all()
        cli.emit({"status": "CHANGED", "version": done["version"], "lines": list(plan.lines), "notes": list(plan.notes), "store": store.current().keys_openbao})
        return 0
    except cli._CliRefusal as exc:
        return cli._refuse(exc.code, exc)
    except (StoredKeyError, SettingsError) as exc:
        return cli._refuse("SECRETS_REFUSED", str(exc))
    except (ConductorError, OSError, ValueError) as exc:
        return cli._refuse(cli._error_code(exc), str(exc))


def _needs_controller_for_store(service: KeyService, config: dict[str, Any]) -> bool:
    sources = [service.store.get(str(config[field])) for field in ("role_id_key", "secret_id_key")]
    return any(item is not None and item.source == "systemd" for item in sources)


def store_test(service: KeyService, config: dict[str, Any]) -> dict[str, Any]:
    """Log in to the key store with the stored role ID and secret ID.  Nothing is read from or written to it."""
    from . import openbao
    from .key_store import KeyUnavailable
    host = openbao_host(config)
    try:
        client = openbao.BaoClient(config, credentials=lambda: (service.store.resolve(str(config["role_id_key"]), host=host).value, service.store.resolve(str(config["secret_id_key"]), host=host).value),
                                   context=openbao.context_for(config, service.store.state_dir))
        client.login_test(str(config["role_id_key"]))
    except KeyUnavailable as exc:
        return {"ok": False, "address": config["address"], "words": str(exc)}
    return {"ok": True, "address": config["address"], "words": f"The key store at {host} accepted the controller's AppRole login. No secret was read or written."}


def add_parser(sub: Any, yes_flag: Any) -> None:
    secrets_parser = sub.add_parser("secrets", help="the stored API keys of hosted API connections: list, add, rotate, remove, test (workstation only; a key's value is typed hidden or piped, never an argument)")
    secrets_sub = secrets_parser.add_subparsers(dest="secrets_command", required=True)
    secrets_sub.add_parser("list", help="list the stored keys: name, source, hosts, status, version, stated expiry and users (never a value)")
    show = secrets_sub.add_parser("show", help="show one stored key and the history of its versions (never a value)")
    show.add_argument("name", help="the name of the stored key to show (see `forgecommand secrets list`)")
    add = secrets_sub.add_parser("add", help="add a stored key; the value is typed with hidden input or piped in, never an argument")
    add.add_argument("name", help="a short name for it, for example hosted-one (lowercase letters, digits, hyphens)")
    add.add_argument("--source", required=True, choices=list(SOURCES), help="systemd (a credential of the controller's service), encrypted (kept encrypted in this database) or openbao (read from the key store)")
    add.add_argument("--host", action="append", metavar="HOST", help="a host name the key may be sent to (repeat for up to eight, for example api.example.test); required")
    add.add_argument("--expires", metavar="DATE", help="the key's stated expiry, YYYY-MM-DD; Status warns 14 days before it")
    add.add_argument("--mount", help="for a key kept in the key store: the KV version 2 mount")
    add.add_argument("--path", help="for a key kept in the key store: the secret's path")
    add.add_argument("--field", help="for a key kept in the key store: the field holding the key")
    add.add_argument("--enter-value", action="store_true", help="for a key kept in the key store: type (or pipe) the value and write it to the store, instead of reading what is already there")
    add.add_argument("--purpose", choices=["api", "ssh"], default="api", help="api (the default): a key sent to a provider's host; ssh: an unencrypted Ed25519 SSH key the controller signs in to a machine with "
                                                                               "(never used as an API key; bound to the machine's address with --host)")
    add.add_argument("--key-file", metavar="PATH", help="for an ssh key: the OpenSSH private key file to store (or pipe the file's text in)")
    yes_flag(add)
    rotate = secrets_sub.add_parser("rotate", help="put in a new value: it is stored as pending, proved with one small call per connection that uses the key, then switched in; a failed proof changes nothing")
    rotate.add_argument("name", help="the name of the stored key to give a new value (see `forgecommand secrets list`)")
    rotate.add_argument("--host", action="append", metavar="HOST", help="change the hosts the key may be sent to (the value must be entered again)")
    rotate.add_argument("--expires", metavar="DATE", help="a new stated expiry, YYYY-MM-DD (or none to clear it)")
    rotate.add_argument("--enter-value", action="store_true", help="for a key kept in the key store: type (or pipe) the new value and write it to the store, instead of using the newest version already there")
    rotate.add_argument("--key-file", metavar="PATH", help="for an ssh key: the OpenSSH private key file holding the new key (or pipe the file's text in; not both)")
    yes_flag(rotate)
    remove = secrets_sub.add_parser("remove", help="remove a stored key and wipe its value (refused while a connection uses it)")
    remove.add_argument("name", help="the name of the stored key to remove (see `forgecommand secrets list`)")
    yes_flag(remove)
    test = secrets_sub.add_parser("test", help="read the key now and ask each connection's provider for its model list (no prompt is sent)")
    test.add_argument("name", help="the name of the stored key to try (see `forgecommand secrets list`)")
    store = secrets_sub.add_parser("store", help="the key store (an OpenBao/Vault-compatible server, reached with AppRole) that keys may be read from; off until set up (workstation only)")
    store_sub = store.add_subparsers(dest="store_command", required=True)
    store_sub.add_parser("show", help="show the key store setting (no secret)")
    store_sub.add_parser("test", help="log in to the key store with the stored role ID and secret ID; nothing is read or written")
    store_set = store_sub.add_parser("set", help="set up or change the key store; the role ID and the secret ID are stored keys (systemd or encrypted) bound to the store's host")
    store_set.add_argument("--address", help="the key store's address, for example https://bao.example.test:8200 (https only)")
    store_set.add_argument("--role-id-key", help="the stored key that holds the AppRole role ID")
    store_set.add_argument("--secret-id-key", help="the stored key that holds the AppRole secret ID")
    store_set.add_argument("--approle-mount", help="the AppRole auth mount (default approle)")
    store_set.add_argument("--ca-file", help="a private certificate authority file (directly inside the controller's keys directory, or under a system certificate directory)")
    store_set.add_argument("--reason", default="changed at the workstation command line", help="why, for the history")
    yes_flag(store_set)
    store_clear = store_sub.add_parser("clear", help="forget the key store setting (refused while a key is read from it)")
    store_clear.add_argument("--reason", default="changed at the workstation command line", help="why, for the history")
    yes_flag(store_clear)


def now() -> datetime:
    return datetime.now(UTC)
