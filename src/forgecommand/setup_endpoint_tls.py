"""``setup endpoint tls`` (ECO-D-071): make an existing endpoint use its model host's secure front (machine-mode TLS), and set or clear explicit client certificate paths, without editing controller.json.

* ``ENDPOINT --machine MACHINE_ID`` moves the endpoint to ``https://FRONT-ADDRESS:PORT`` (the endpoint's own path is kept) and writes the machine-mode ``tls`` entry for that address and port.  The front's address
  and port are never taken from the person once this controller's machine authority has recorded them (when it signed the front certificate for the machine's current grant); the recorded ones are used.
* First time (nothing recorded, or only for an earlier grant) the controller cannot sign a front certificate until the endpoint is already https at the front's literal address, so ``--front ADDRESS:PORT`` (a literal
  IP address and port) names where the model host's front listens.  The plan then skips the live identity check (the front has no certificate yet) and says so; every connection accepts only a certificate this
  controller's machine authority signed for this machine and its current grant, so until the machine's next report brings one the model server is unreachable (fails closed).  With a record, ``--front`` must equal it.
* The machine must be enrolled (not refused or revoked), hold an open, unexpired telemetry grant, and that grant must be for this endpoint; the recorded front must belong to that same grant.  Anything unknown refuses.
* The model identity is read through the staged policy (the controller's own seam: its trust root and grant check) at the new address and must match the identity the endpoint records: the same server, a new route.
* ``--client-certificate PATH --client-key PATH`` (both or neither) names the controller's client certificate for a machine-mode entry; ``--clear-client-certificate`` removes both, so the controller's own
  authority-issued certificate is used again.  These need no ``--machine`` on an endpoint that already uses machine mode.
* A change is planned first (reads only, a digest) and made only with ``--confirm DIGEST`` by ``setup_endpoint.apply``'s backup, record, atomic replace and load check; confirm re-reads everything the plan read.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import shlex
import sqlite3
import stat
import urllib.parse
from datetime import UTC
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import model_change as mc
from . import setup_endpoint as se
from . import setup_endpoint_network as sen
from .config import Settings
from .errors import ConfigurationError
from .inference_policy import MAX_TARGETS, InferenceNetworkPolicy, active_grant_check

RECORD_TLS = "endpoint-tls"
RELOAD_NOTE = ("No restart is needed: the running controller reads config/controller.json again by itself before it starts new work, once no worker is running, and until then it keeps working with the last good settings "
               "(a file that does not load is not used).")


def wrong_front_note(root: str, endpoint_id: str, machine: str | None) -> str:
    """The one way to put a mistyped ``--front`` right (nothing needs restoring by hand); named in the first-time plan, the confirm answer and the wizard."""
    who = f" --machine {shlex.quote(machine)}" if machine else " --machine MACHINE_ID"
    return (f"If the front address you gave is wrong, run this command again with the right one: forgecommand --root {root} setup endpoint tls {shlex.quote(endpoint_id)}{who} --front RIGHT-ADDRESS:PORT --plan, then the same with --confirm and the digest that plan prints. "
            "It replaces the front entry this change wrote and keeps everything else.")


def _no(code: str, what: str, why: str, nxt: str) -> mc.ModelChangeRefusal:
    return se._no(code, what, why, nxt)  # noqa: SLF001 - cross-module private reuse by the ECO-D-071 TLS setup (same package)


def _port(url: str) -> int | None:
    parts = urlsplit(url)
    return parts.port or {"https": 443, "http": 80}.get(parts.scheme)


def _controller_uid() -> int:
    return os.geteuid()


def _shown(given: str, resolved: str) -> str:
    return repr(resolved[:200]) + ("" if given == resolved else f" (given as {given[:120]!r}, a link to it)")


def _check_link_folders(given: str, name: str, me: int) -> None:
    """The controller opens the path as given at every connection, so whoever can change the folder holding a symbolic link on that path can repoint it later: each such folder gets the same rules as the resolved file's folder."""
    parts = Path(given).parts
    current = parts[0] if parts else ""
    for part in parts[1:41]:
        link = os.path.join(current, part)
        current = link
        try:
            if not stat.S_ISLNK(os.lstat(link).st_mode):
                continue
            folder = os.path.dirname(link)
            folder_stat = os.stat(folder)
        except OSError:
            continue
        quoted = shlex.quote(folder)
        if folder_stat.st_mode & 0o022:
            raise _no("CLIENT_DIR_MODE", f"The folder {folder[:200]!r} holds the link {link[:200]!r} on the path given for {name}, and can be changed by other users.", "Someone who can change that folder can repoint the link to a file of their own, and the controller follows it at every connection.",
                      f"run: chmod go-w {quoted} then give {name} again.")
        if folder_stat.st_uid not in (me, 0):
            raise _no("CLIENT_DIR_OWNER", f"The folder {folder[:200]!r} holds the link {link[:200]!r} on the path given for {name}, and belongs to user id {folder_stat.st_uid}, not to the controller's user ({me}) or root.", "Its owner can repoint the link at any time.",
                      f"run, as an administrator: chown {me} {quoted} (or chown root {quoted}) then give {name} again.")


def check_client_files(certificate: str, key: str) -> None:
    """Refuse a client certificate or key whose file, or the folder holding it, another user could change or read (symlinks resolved first).

    The files are read again at every connection and their contents are deliberately not bound into the plan, because a renewal rewrites them; so what is checked is who could write them:
    the resolved file and its folder must not be writable by group or other and must belong to the controller's user or root; the key must also not be readable by group or other.  When the given path is or passes through a symbolic link, the folder holding each link is held to the same rules (the controller follows the path as given).
    Run at plan and again just before the configuration file is replaced."""
    me = _controller_uid()
    for given, name, strict in ((certificate, "--client-certificate", False), (key, "--client-key", True)):
        try:
            resolved = os.path.realpath(given)
            file_stat = os.stat(resolved)
            folder = os.path.dirname(resolved)
            folder_stat = os.stat(folder)
        except OSError:
            raise _no("CLIENT_FILE", f"{name} {given[:120]!r} is not a readable file.", "It could not be examined, and every connection to the model host would be refused.", f"check the path, then give {name} again.") from None
        shown, quoted, quoted_folder = _shown(given, resolved), shlex.quote(resolved), shlex.quote(folder)
        if file_stat.st_mode & (0o077 if strict else 0o022):
            if strict:
                raise _no("CLIENT_KEY_MODE", f"{name} {shown} can be read or written by other users.", "A private key that others can read is no longer private; anyone with access could present the controller's certificate.", f"run: chmod 600 {quoted} then give {name} again.")
            raise _no("CLIENT_CERT_MODE", f"{name} {shown} can be written by other users.", "Anyone who could change that file could swap in a certificate the controller would then present.", f"run: chmod go-w {quoted} then give {name} again.")
        if file_stat.st_uid not in (me, 0):
            raise _no("CLIENT_FILE_OWNER", f"{name} {shown} belongs to user id {file_stat.st_uid}, not to the controller's user ({me}) or root.", "Its owner can rewrite it at any time, and the controller reads it again at every connection.",
                      f"run, as an administrator: chown {me} {quoted} (or chown root {quoted}) then give {name} again.")
        if folder_stat.st_mode & 0o022:
            raise _no("CLIENT_DIR_MODE", f"The folder {folder[:200]!r} holding {name} {shown} can be changed by other users.", "Someone who can change the folder can replace the file in it with one of their own.", f"run: chmod go-w {quoted_folder} then give {name} again.")
        if folder_stat.st_uid not in (me, 0):
            raise _no("CLIENT_DIR_OWNER", f"The folder {folder[:200]!r} holding {name} {shown} belongs to user id {folder_stat.st_uid}, not to the controller's user ({me}) or root.", "Its owner can replace the file in it at any time.",
                      f"run, as an administrator: chown {me} {shlex.quote(folder)} (or chown root {shlex.quote(folder)}) then give {name} again.")
        if resolved != given:
            _check_link_folders(given, name, me)


def _client_paths(certificate: str | None, key: str | None) -> tuple[str, str] | None:
    """Both or neither; absolute paths of regular readable files.  ``None`` when neither was given."""
    if certificate is None and key is None:
        return None
    for given, name, other in ((certificate, "--client-certificate", "--client-key"), (key, "--client-key", "--client-certificate")):
        if given is None:
            raise _no("CLIENT_PAIR", f"{name} was given without {other}.", "The controller presents a certificate and its private key together; one without the other cannot be loaded and would refuse every connection.",
                      "give both: --client-certificate PATH --client-key PATH (or --clear-client-certificate to use the controller's own certificate again).")
    for given, name in ((certificate, "--client-certificate"), (key, "--client-key")):
        assert given is not None
        if "\x00" in given or not os.path.isabs(given):
            raise _no("CLIENT_PATH", f"{name} {given[:120]!r} is not an absolute file path.", "A relative path means something different depending on where the controller was started.", f"write the full path, starting with /, for {name}.")
        try:
            if not stat.S_ISREG(os.stat(given).st_mode) or not os.access(given, os.R_OK):
                raise OSError("not a readable regular file")
        except OSError:
            raise _no("CLIENT_FILE", f"{name} {given[:120]!r} is not a readable file.", "The controller could not load it, and every connection to the model host would be refused.",
                      f"check the path and that the controller's user can read it, then give {name} again.") from None
    assert certificate is not None and key is not None
    check_client_files(certificate, key)
    return certificate, key


def _read_grant(database: Path, machine: str, endpoint_id: str, now: str) -> tuple[str, str]:
    """``(grant id, state of the machine)`` from the controller database (read-only); a refusal for every way the machine cannot hold this endpoint's grant."""
    try:
        connection = sqlite3.connect(f"file:{urllib.parse.quote(str(database))}?mode=ro", uri=True, timeout=3.0)
        try:
            identity = connection.execute("SELECT state FROM machine_identities WHERE machine_id=?", (machine,)).fetchone()
            grants = connection.execute("SELECT grant_id,endpoint_id FROM machine_telemetry_grants WHERE machine_id=? AND ended_at IS NULL AND expires_at>?", (machine, now)).fetchall()
        finally:
            connection.close()
    except (OSError, sqlite3.Error):
        raise _no("UNKNOWN", "The controller database could not be read.", "Whether the machine is enrolled and holds a grant cannot be told, so nothing is trusted.", "check that the controller has run and that the state folder is readable, then run this again.") from None
    if identity is None or identity[0] not in ("QUARANTINED", "APPROVED"):
        raise _no("NOT_ENROLLED", f"Machine {machine!r} is not an enrolled machine (or it was refused or revoked).", "Only a machine this controller enrolled can have its secure front trusted.",
                  "check the id with: forgecommand machine pending (and forgecommand machine list), or enroll the model host first (forgecommand machine code).")
    if not grants:
        raise _no("NO_GRANT", f"Machine {machine!r} holds no active telemetry grant.", "The grant is what ties the machine to this model server; without it the controller will not connect.",
                  f"grant it for this endpoint first, as an administrator at a terminal: forgecommand machine telemetry-grant --machine-id {machine} --endpoint {endpoint_id} (for example --actor alice --reason front), then run this again.")
    mine = [grant for grant, owner in grants if owner == endpoint_id]
    if not mine:
        names = ", ".join(sorted({repr(owner) for _grant, owner in grants}))
        raise _no("GRANT_OTHER", f"Machine {machine!r}'s active grant is for {names}, not for {endpoint_id!r}.", "The controller only trusts a front for the endpoint the grant was made for.",
                  f"end that grant and grant {endpoint_id!r} instead, or give the endpoint the grant is for, then run this again.")
    return mine[0], identity[0]


def _parse_front(given: str) -> tuple[str, int]:
    """``ADDRESS:PORT`` with a literal IPv4 address, or a bracketed IPv6 address, and a port 1-65535; anything else is refused in plain words."""
    form = "--front 10.42.0.10:8443 (or --front [fd00::10]:8443 for IPv6)"
    text = given if isinstance(given, str) else ""
    bad = "\x00" in text or not text.isprintable() or text != text.strip() or len(text) > 80
    host, separator, port_text = ("", "", "")
    if not bad:
        if text.startswith("["):
            host, separator, port_text = text[1:].partition("]:")
            host = host if separator else ""
        else:
            host, separator, port_text = text.rpartition(":")
            bad = ":" in host
    try:
        address = ipaddress.ip_address(host)
        if text.startswith("[") != (address.version == 6) or not port_text.isascii() or not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
            raise ValueError("form")
    except ValueError:
        bad = True
    if bad or not separator:
        raise _no("FRONT_FORM", f"--front {text[:80]!r} is not a literal address and port.", "The controller signs the front certificate for one literal IP address and port, never a host name, and a name could be pointed somewhere else later.",
                  f"write the address the model host's front listens on, with its port, as {form}.")
    return str(address), int(port_text)


def _front(state: Path, machine: str, grant_id: str, endpoint_id: str, given: tuple[str, int] | None) -> tuple[str, int, bool]:
    """``(address, port, recorded)``: the front this controller recorded for the current grant, or, when none is recorded for it, the one ``--front`` names (``recorded`` is then false)."""
    from .machine_ca import FRONT_DIRECTORY, MachineAuthority
    authority = MachineAuthority(state)
    if authority.front_record_state(machine) == "untrusted":
        raise _no("FRONT_RECORD_UNREADABLE", f"The secure-front record for machine {machine!r} ({authority.root / FRONT_DIRECTORY / (machine + '.json')}) is there but cannot be trusted: it is unreadable, a link, or not a record this controller wrote.",
                  "The record says which address and certificates the controller signed; a damaged or replaced file could point the endpoint at an address the controller never signed for, so --front is not accepted over it.",
                  "check that file, or remove it, as the user the controller runs as, then run this again (remove it only if you are sure; the machine's next report records the front again).")
    recorded = authority.front_certificate_digests(machine)
    first_time = "if this is the first time, give the address and port the model host's front listens on: --front ADDRESS:PORT (for example --front 10.42.0.10:8443)"
    if recorded is None or recorded[0] != grant_id:
        if given is not None:
            return given[0], given[1], False
        if recorded is None:
            raise _no("FRONT_MISSING", f"This controller has no record of a secure front for machine {machine!r}.", "It records the front when it signs the front certificate, which only happens once the endpoint is https at the front's address; there is nothing yet to take the address from.",
                      f"{first_time}, then run this again with --plan.")
        raise _no("FRONT_GRANT", f"The recorded front for machine {machine!r} belongs to an earlier grant, not the active one for {endpoint_id!r}.", "A front certificate outlives its grant; the controller refuses one signed under another grant.",
                  f"{first_time}; or wait for the model host's next report so it fetches a certificate for the current grant, then run this again.")
    if given is not None and (sen._canon(given[0]), given[1]) != (sen._canon(recorded[1]), recorded[2]):  # noqa: SLF001 - cross-module private reuse by the ECO-D-071 TLS setup (same package)
        raise _no("FRONT_MISMATCH", f"--front {given[0]}:{given[1]} is not the front this controller recorded for machine {machine!r}, {recorded[1]}:{recorded[2]}.", "The controller already signed a front certificate for that address and port; another address would not be covered by it.",
                  f"leave --front out to use the recorded one, or give --front {recorded[1]}:{recorded[2]}.")
    return recorded[1], recorded[2], True


def build(settings: Settings, *, endpoint_id: str, machine: str | None, front: str | None = None, client_certificate: str | None, client_key: str | None, clear_client: bool, reason: str | None,
          seams: mc.Seams) -> dict[str, Any]:
    if not se.ENDPOINT_ID.fullmatch(endpoint_id or ""):
        raise _no("ID", f"{(endpoint_id or '')[:80]!r} is not a usable endpoint id.", "An id is a short lower-case name used in later commands.", "use the id of a configured model server (see: forgecommand setup endpoint list).")
    if machine is not None and not se.MACHINE_ID.fullmatch(machine):
        raise _no("MACHINE", f"{machine[:80]!r} is not a usable machine id.", "A machine id is the lower-case name the machine was enrolled with.", "use letters, digits and dashes, starting with a letter, for example example-machine.")
    given_front = None
    if front is not None:
        if machine is None:
            raise _no("FRONT_FORM", "--front was given without --machine.", "--front names where a machine's secure front listens, so it needs the machine whose grant covers it.", f"add --machine MACHINE_ID, for example: forgecommand setup endpoint tls {endpoint_id} --machine example-machine --front 10.42.0.10:8443 --plan.")
        given_front = _parse_front(front)
    if clear_client and (client_certificate is not None or client_key is not None):
        raise _no("FORM", "--clear-client-certificate cannot be combined with --client-certificate or --client-key.", "One command either sets the paths or clears them.", "give one of them.")
    paths = _client_paths(client_certificate, client_key)
    if machine is None and paths is None and not clear_client:
        raise _no("FORM", "Nothing to change was given.", "Say which machine's secure front to use, or which client certificate to set or clear.",
                  f"add --machine MACHINE_ID, or --client-certificate PATH --client-key PATH, or --clear-client-certificate (for example: forgecommand setup endpoint tls {endpoint_id} --machine example-machine --plan).")
    before, body, _status, policy, entries = sen._read(settings)  # noqa: SLF001 - cross-module private reuse by the ECO-D-071 TLS setup (same package)
    entry = next((item for item in entries if item.get("endpoint_id") == endpoint_id), None)
    if entry is None:
        raise _no("UNKNOWN", f"No model server called {endpoint_id!r} is configured.", "Only an existing model server can be moved to its secure front.", "check the id with: forgecommand setup endpoint list, or add it with: forgecommand setup endpoint add.")
    old_url = str(entry.get("url"))
    old = urlsplit(old_url)
    old_host, old_port = (sen._canon(old.hostname) if old.hostname else None), _port(old_url)  # noqa: SLF001 - cross-module private reuse by the ECO-D-071 TLS setup (same package)
    raw = body.get("inference_network_policy")
    state = Path(settings.database).parent
    others = [item for item in entries if item.get("endpoint_id") != endpoint_id]

    def used_by_others(host: str | None, port: int | None) -> list[str]:
        return [str(o.get("endpoint_id")) for o in others if sen._host(o) == host and (port is None or _port(str(o.get("url"))) == port)]  # noqa: SLF001 - cross-module private reuse by the ECO-D-071 TLS setup (same package)

    notes: list[str] = []
    changed: dict[str, Any] = {}
    grant_id = front_address = front_port = None
    recorded_front = True
    address: str | None
    port: int | None
    if machine is not None:
        now = seams.clock().astimezone(UTC).isoformat(timespec="seconds")
        grant_id, _state = _read_grant(state / "controller.sqlite3", machine, endpoint_id, now)
        front_address, front_port, recorded_front = _front(state, machine, grant_id, endpoint_id, given_front)
        host = f"[{front_address}]" if ":" in front_address else front_address
        new_url = urllib.parse.urlunsplit(("https", f"{host}:{front_port}", old.path, "", ""))
        address = sen._canon(front_address)  # noqa: SLF001 - cross-module private reuse by the ECO-D-071 TLS setup (same package)
        port = front_port
    else:
        if policy is None or old.scheme != "https" or old_host is None or policy.tls_entry(old_host, old_port) is None or policy.tls_entry(old_host, old_port).mode != "machine":  # type: ignore[union-attr]
            raise _no("NOT_MACHINE", f"{endpoint_id!r} does not use a machine-mode secure front yet, so it has no client certificate to set.", "Client certificate paths belong to a machine-mode tls entry (a model host this controller enrolled).",
                      f"move it to its front first: forgecommand setup endpoint tls {endpoint_id} --machine MACHINE_ID --plan.")
        new_url, address = old_url, old_host
        port = old_port
    assert address is not None and port is not None
    new_policy: dict[str, Any] = dict(raw) if isinstance(raw, dict) else {}
    tls = [dict(item) for item in new_policy.get("tls", []) if isinstance(item, dict)]
    existing = next((item for item in tls if sen._canon(str(item.get("address"))) == address and item.get("port") == port), None)  # noqa: SLF001 - cross-module private reuse by the ECO-D-071 TLS setup (same package)
    if machine is None:
        if existing is None:
            raise _no("NOT_MACHINE", f"{endpoint_id!r} has no machine-mode tls entry for {address}:{port}.", "Client certificate paths belong to a machine-mode tls entry, and none matches this endpoint's address and port.",
                      f"move it to its front first: forgecommand setup endpoint tls {endpoint_id} --machine MACHINE_ID --plan.")
        machine_id = existing.get("machine_id")
    else:
        machine_id = machine
    new_entry: dict[str, Any] = {"address": address, "port": port, "mode": "machine", "machine_id": machine_id}
    if paths is not None:
        new_entry["client_certificate"], new_entry["client_key"] = paths
    elif not clear_client:
        # explicit paths already set for this machine (at this address, or at the entry being replaced) stay
        previous = next((item for item in (existing, next((i for i in tls if old_host and sen._canon(str(i.get('address'))) == old_host and i.get('port') == old_port), None)) if item is not None and item.get('mode') == 'machine' and item.get('machine_id') == machine_id), None)  # noqa: SLF001 - cross-module private reuse by the ECO-D-071 TLS setup (same package)
        for key in ("client_certificate", "client_key"):
            if previous is not None and previous.get(key) is not None:
                new_entry[key] = previous[key]
    # the old tls entry goes unless another endpoint still connects to that address and port
    removed: list[str] = []
    old_entry = next((item for item in tls if old_host and sen._canon(str(item.get("address"))) == old_host and item.get("port") == old_port), None)  # noqa: SLF001 - cross-module private reuse by the ECO-D-071 TLS setup (same package)
    if existing is not None and used_by_others(address, port) and (existing.get("mode") != "machine" or existing.get("machine_id") != machine_id):
        raise _no("SHARED_ENTRY", f"{', '.join(repr(n) for n in used_by_others(address, port))} already connects to {address}:{port}, which has its own tls entry (" + (f"machine {existing.get('machine_id')!r}" if existing.get("mode") == "machine" else "a pinned certificate") + f") that is not machine {machine_id!r}'s.",
                  "Replacing that entry would change what the other endpoint trusts at that address without it being part of this change.",
                  "give that endpoint its own address and port first (or move it with this command), or choose the front of the machine that entry belongs to; nothing was changed.")
    tls = [item for item in tls if not (sen._canon(str(item.get("address"))) == address and item.get("port") == port)]  # noqa: SLF001 - cross-module private reuse by the ECO-D-071 TLS setup (same package)
    if old_entry is not None and (old_host, old_port) != (address, port):
        if used_by_others(old_host, old_port):
            notes.append(f"The old tls entry for {old_host}:{old_port} is kept: {', '.join(repr(n) for n in used_by_others(old_host, old_port))} still connects to it.")
        else:
            tls = [item for item in tls if item is not old_entry]
            removed.append(f"tls entry {old_host}:{old_port}")
    tls.append(new_entry)
    targets = list(new_policy.get("private_targets", []))
    try:
        covered = policy is not None and policy.allows_address(address)
    except ConfigurationError:
        covered = False
    added_target = None
    if not covered:
        if len(targets) >= MAX_TARGETS:
            raise _no("POLICY", f"The policy already lists {MAX_TARGETS} targets.", "That is the most it can hold.", "remove one you no longer use with: forgecommand setup endpoint network --remove-target ADDRESS --plan.")
        targets.append(address)
        added_target = address
    if old_host and old_host != address and old_host in [sen._canon(str(t)) for t in targets] and not used_by_others(old_host, None) \
            and not any(sen._canon(str(item.get("address"))) == old_host for item in tls):  # noqa: SLF001 - cross-module private reuse by the ECO-D-071 TLS setup (same package)
        targets = [t for t in targets if sen._canon(str(t)) != old_host]  # noqa: SLF001 - cross-module private reuse by the ECO-D-071 TLS setup (same package)
        removed.append(f"private target {old_host}")
    elif old_host and old_host != address and old_host in [sen._canon(str(t)) for t in targets] and (used_by_others(old_host, None) or any(sen._canon(str(i.get("address"))) == old_host for i in tls)):  # noqa: SLF001 - cross-module private reuse by the ECO-D-071 TLS setup (same package)
        notes.append(f"The private target {old_host} is kept: another endpoint or tls entry still uses it.")
    new_policy["private_targets"], new_policy["tls"] = targets, tls
    if old.scheme == "http" and old_host not in (None, *sen.LOOPBACK_HOSTS) and not sen._plain_users([{**o} for o in others]) and (new_policy.get("allow_plain_http") or new_policy.get("acknowledgement")):  # noqa: SLF001 - cross-module private reuse by the ECO-D-071 TLS setup (same package)
        notes.append("No model server uses plain HTTP off this machine anymore, but allow_plain_http, the acknowledgment and insecure_network stay as they are. To switch them off: forgecommand setup endpoint network --clear-plain-http --plan.")
    try:
        staged = InferenceNetworkPolicy.from_body(new_policy)
    except ConfigurationError as exc:
        raise _no("POLICY", "The policy this would produce is not valid.", str(exc)[:300], "check the machine and address, or report this message.") from None
    if new_url == old_url and staged.to_body() == (policy.to_body() if policy is not None else None):
        raise _no("UNCHANGED", "The endpoint already uses this front and these client certificate settings.", "Nothing needs to change.", "nothing to do.")
    # the live check: the staged policy as the controller binds it, the identity at the new URL must be the one the endpoint records
    known = {str(o.get("endpoint_id")): str(o.get("url")) for o in entries}
    known[endpoint_id] = new_url
    bound = staged.bound_to(state).with_grant_check(active_grant_check(state / "controller.sqlite3", known))
    recorded = settings.endpoint(endpoint_id)
    draft = se.draft_endpoint(endpoint_id, new_url, recorded.served_model_id, list(recorded.model_roles), recorded.context_capacity, recorded.max_output_tokens or 4096, recorded.supports_developer_role)

    def different(reasons: str) -> mc.ModelChangeRefusal:
        return _no("IDENTITY", f"The server at {new_url} does not serve {recorded.served_model_id!r}, the model {endpoint_id!r} records.", f"It is a different server or a different model ({reasons[:200]}). Moving the endpoint would change what the controller trusts it to be.",
                   "check that the front belongs to the same model server; to use a different one add it as a new endpoint (forgecommand setup endpoint add).")
    live = recorded_front
    if live:
        identity = se.read_identity(draft, seams, model=recorded.served_model_id, policy=bound, missing_model=different)
        if identity["served_model_id"] != recorded.served_model_id or (recorded.catalog_digest != se._unobserved("catalog") and identity["catalog_digest"] != recorded.catalog_digest):  # noqa: SLF001 - cross-module private reuse by the ECO-D-071 TLS setup (same package)
            raise different("its model list differs from the recorded one")
        catalog_digest = identity["catalog_digest"]
    else:
        catalog_digest = recorded.catalog_digest        # nothing was read: the front has no certificate yet
    new_body = json.loads(before.decode("utf-8"))
    for item in new_body["inference_endpoints"]["endpoints"]:
        if isinstance(item, dict) and item.get("endpoint_id") == endpoint_id:
            item["url"] = new_url
    new_body["inference_network_policy"] = new_policy
    after = mc.render_config(new_body)
    try:
        Settings.from_body(Path(settings.root), json.loads(after.decode("utf-8")))
    except ConfigurationError as exc:
        raise _no("INVALID", "The configuration this would write does not load.", str(exc)[:400], "keep the configuration as it is, or report this message.") from None
    changed["inference_endpoints.url"] = {"endpoint_id": endpoint_id, "before": old_url, "after": new_url}
    changed["inference_network_policy.tls"] = {"before": [item.to_body() for item in policy.tls] if policy is not None else [], "after": [item.to_body() for item in staged.tls], "added_or_replaced": new_entry, "removed": [r for r in removed if r.startswith("tls")]}
    changed["inference_network_policy.private_targets"] = {"before": list(policy.targets) if policy is not None else [], "after": list(staged.targets), "added": added_target, "removed": [r for r in removed if r.startswith("private")]}
    if not live:
        checked_first = ["the machine is enrolled (not refused or revoked)", "it holds an open, unexpired telemetry grant for this endpoint", "--front is a literal address and port",
                         "NOT checked: the model identity at the new address (the front has no certificate yet, so nothing was contacted)", "the staged policy loads and the configuration that would be written loads"]
        notes.append(f"No front is recorded for this grant, so {front_address}:{front_port} is the address you gave and the model server there was not read. The controller signs the front certificate for exactly this address on the machine's next report after the running controller has reloaded this configuration (it reloads by itself, no restart is needed). "
                     "Every connection only accepts a certificate this controller's machine authority signed for this machine and its current grant, so until then the model server is unreachable (it fails closed); the Fleet and dispatch identity comparison still runs before any work is sent.")
    checked = ["the machine is enrolled (not refused or revoked)", "it holds an open, unexpired telemetry grant for this endpoint", "the recorded front belongs to that grant (its address and port come from the record)",
               "the staged policy loads, and the model identity read at the new address matches the one recorded", "the configuration that would be written loads"] if machine is not None else \
              ["the entry is machine mode", "the client certificate files are regular readable files (or are being cleared)", "the model identity read through the staged policy matches the one recorded", "the configuration that would be written loads"]
    if not live:
        checked = checked_first
    inputs = {"endpoint_id": endpoint_id, "machine": machine, "grant_id": grant_id, "front": None if front_address is None else f"{front_address}:{front_port}", "front_recorded": recorded_front, "live_check": live, "url": new_url,
              "client_certificate": None if paths is None else list(paths), "clear_client_certificate": clear_client, "served_model_id": recorded.served_model_id, "catalog_digest": catalog_digest, "reason": reason}
    digest = se._sha(se._canonical({"action": "tls", "before_sha256": se._sha(before), "after_sha256": se._sha(after), "inputs": inputs}))  # noqa: SLF001 - cross-module private reuse by the ECO-D-071 TLS setup (same package)
    return {"action": "tls", "live_check": live, "front": None if front_address is None else f"{front_address}:{front_port}", "endpoint_id": endpoint_id, "url_before": old_url, "url_after": new_url, "checked": checked, "notes": notes, "changed_keys": changed, "before_sha256": se._sha(before),  # noqa: SLF001 - cross-module private reuse by the ECO-D-071 TLS setup (same package)
            "after_sha256": se._sha(after), "inputs": inputs, "digest": digest, "_after": after, "_before": before, "_expected": new_policy, "_url": new_url}  # noqa: SLF001 - cross-module private reuse by the ECO-D-071 TLS setup (same package)


def apply(settings: Settings, plan: dict[str, Any], *, actor: str) -> dict[str, Any]:
    expected, url = plan["_expected"], plan["_url"]

    def check(loaded: Settings) -> None:
        held = loaded.inference_network_policy
        if held is None or held.to_body() != InferenceNetworkPolicy.from_body(expected).to_body():
            raise ConfigurationError("the loaded inference network policy is not the one the plan described")
        if loaded.endpoint(plan["endpoint_id"]).url != url:
            raise ConfigurationError("the loaded endpoint address is not the one the plan described")
    paths = plan["inputs"].get("client_certificate")

    def before_replace() -> None:
        if paths is not None:
            check_client_files(paths[0], paths[1])       # the files may have changed since the plan: checked again just before the configuration is replaced
    return se.apply(settings, plan, actor=actor, action="setup endpoint tls", record_directory=RECORD_TLS, check=check, before_replace=before_replace)


def add_parser(endpoint_sub: Any) -> None:
    tls = endpoint_sub.add_parser("tls", help="use a model host's secure front (machine-mode TLS) for an endpoint, or set/clear explicit client certificate paths; plan, then confirm",
                                  description="`--machine MACHINE_ID` moves the endpoint to the https address of that enrolled machine's front (the address and port this controller recorded when it signed the front certificate, or, the first time, the one `--front ADDRESS:PORT` gives; "
                                              "the endpoint's path is kept) and writes the machine-mode tls entry. The machine must hold an active telemetry grant for this endpoint, and the server reached at the new address must "
                                              "be the one the endpoint records. `--client-certificate PATH --client-key PATH` or `--clear-client-certificate` set or remove the controller's client certificate for an endpoint already in machine mode. "
                                              "Every change is planned first and made only with --confirm DIGEST; the previous file is kept as a backup.")
    tls.add_argument("endpoint_id", metavar="ENDPOINT", help="the configured model server (see: forgecommand setup endpoint list)")
    tls.add_argument("--machine", metavar="MACHINE_ID", help="the enrolled machine whose secure front to use (it holds the grant for this endpoint)")
    tls.add_argument("--front", metavar="ADDRESS:PORT", help="first time only (needs --machine): the literal IP address and port the model host's front listens on, for example 10.42.0.10:8443 or [fd00::10]:8443; "
                     "needed while this controller has no front recorded for the machine's current grant, and must equal the recorded one once it has")
    tls.add_argument("--client-certificate", metavar="PATH", help="absolute path of the controller's client certificate for this model host (needs --client-key)")
    tls.add_argument("--client-key", metavar="PATH", help="absolute path of its private key (needs --client-certificate)")
    tls.add_argument("--clear-client-certificate", action="store_true", help="remove both paths; the controller's own authority-issued client certificate is used again")
    tls.add_argument("--reason", help="why, recorded beside the backup")
    tls.add_argument("--plan", action="store_true", help="show the exact change, what was checked and the digest that confirms it, then stop; nothing changes")
    tls.add_argument("--confirm", metavar="DIGEST", help="make the change the plan showed; refused if the file or anything checked differs from the plan")


def run(args: argparse.Namespace, settings: Settings, confirm: str | None) -> int:
    from . import cli
    if confirm is None and not args.plan:
        raise _no("FORM", "Say whether to plan or confirm.", "A change is shown first and made only with the digest of what was shown.", "add --plan, or --confirm DIGEST after reading a plan.")
    seams = mc.default_seams()
    plan = build(settings, endpoint_id=args.endpoint_id, machine=args.machine, front=args.front, client_certificate=args.client_certificate, client_key=args.client_key, clear_client=args.clear_client_certificate,
                 reason=args.reason, seams=seams)
    root = str(cli._root(args.root))  # noqa: SLF001 - cross-module private reuse by the ECO-D-071 TLS setup (same package)
    first = [] if plan["live_check"] else [f"Nothing contacted the model server. Once the running controller has reloaded this configuration (it does by itself, no restart is needed) and the machine's next report (about a minute) has brought its front certificate, confirm it works: forgecommand --root {root} doctor "
                                           f"(read-only) should not report the model server as unreachable, and forgecommand --root {root} setup endpoint network --show lists the machine-mode entry."]
    wrong = [] if plan["live_check"] else [wrong_front_note(root, plan["endpoint_id"], args.machine)]
    base = {"action": "tls", "live_check": plan["live_check"], "endpoint_id": plan["endpoint_id"], "url_before": plan["url_before"], "url_after": plan["url_after"], "checked": plan["checked"], "notes": plan["notes"], "changes": plan["changed_keys"],
            "before_sha256": plan["before_sha256"], "after_sha256": plan["after_sha256"]}
    if confirm is None:
        flags = f"{shlex.quote(args.endpoint_id)}" + (f" --machine {shlex.quote(args.machine)}" if args.machine else "")
        if args.front:
            flags += f" --front {shlex.quote(args.front)}"
        if args.client_certificate:
            flags += f" --client-certificate {shlex.quote(args.client_certificate)} --client-key {shlex.quote(args.client_key)}"
        if args.clear_client_certificate:
            flags += " --clear-client-certificate"
        if args.reason:
            flags += f" --reason {shlex.quote(args.reason)}"
        cli.emit({"status": "PLAN", **base, "digest": plan["digest"], "next": [f"Nothing was changed. To make this change run: forgecommand --root {root} setup endpoint tls {flags} --confirm {plan['digest']}", RELOAD_NOTE, *first, *wrong]})
        return cli.EXIT_CONFIRMATION_REQUIRED
    if confirm != plan["digest"]:
        raise _no("CHANGED", "That digest is not this change's digest.", "The file, the grant, the recorded front, the server's identity or something else that was checked is not what the plan described, or this is a different command.", "make a new plan with --plan and read it again.")
    from .intents import recorded_local_actor
    done = apply(settings, plan, actor=recorded_local_actor(Path(settings.database).parent))
    cli.emit({"status": "ENDPOINT_TLS_CHANGED", **base, **done, "next": [RELOAD_NOTE, f"See the result: forgecommand --root {root} setup endpoint network --show", *first, *wrong]})
    return cli.EXIT_OK
