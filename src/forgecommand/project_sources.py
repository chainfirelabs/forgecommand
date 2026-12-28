"""Project sources (PX-1h-1): the three administrator settings that say where a person may add projects from.

* ``project_roots``: folders a person may add a project from.  Each entry is ``{"path": "/srv/projects", "allowed": "everyone" | ["<account id>", ...]}``.  The path follows the rules of the readable
  roots (``directory_grants.validate_root_path``) and must be owned by the account the controller runs as; no two entries overlap.
* ``project_git_hosts``: the Git hosts a project may come from, each ``{"scheme": "https"|"ssh", "host", "port", "provider": "github"|"gitlab", "profiles": [...], "allowed_networks": [...]}``.
* ``project_size_cap_mib``: how large an added project may be, 1 to 102400 MiB (2048 unless changed).

All three are empty or at their default until an administrator sets them (secure by default: with no approved folder and no approved host nothing can be added).  Nothing reads them yet: later slices
(PX-1h-2 to PX-1h-4) enforce them.  They are read by ``Settings`` when the controller starts and changed only through ``forgecommand setup setting`` or the Admin Settings card; whether an account id
exists is judged when the setting is changed (an account removed later simply no longer matches).
"""
from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass
from typing import Any, Sequence
from urllib.parse import urlsplit

from . import directory_grants as dg
from . import iana_special
from .directory_grants import DirectoryGrantError

ROOTS_KEY = "project_roots"
HOSTS_KEY = "project_git_hosts"
SIZE_KEY = "project_size_cap_mib"
MAX_ROOTS = 16
MAX_ACCOUNTS = 64
MAX_ACCOUNT = 80
MAX_HOSTS = 32
MAX_PROFILES = 16
MAX_NETWORKS = 16
EVERYONE = "everyone"
SIZE_DEFAULT = 2048
SIZE_MIN = 1
SIZE_MAX = 102400
SCHEMES = ("https", "ssh")
DEFAULT_PORTS = {"https": 443, "ssh": 22}
PROFILE_NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
NO_PROFILE = "none"


def provider_names() -> tuple[str, ...]:
    """The Git hosting providers ForgeCommand knows: the one vocabulary in ``repositories.SUPPORTED_PROVIDERS`` (imported here, not at module
    load, because ``config`` imports this module and ``repositories`` imports ``config``)."""
    from .repositories import SUPPORTED_PROVIDERS
    return SUPPORTED_PROVIDERS


ROOT_KEYS = frozenset({"path", "allowed"})
HOST_KEYS = frozenset({"scheme", "host", "port", "provider", "profiles", "allowed_networks"})
WORDS = dg.RootWords("/srv/projects", "where any file on this machine could be added as a project", "where projects must never be added from",
                     "so the controller's own files, other projects or credentials could be added as someone's project")
_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")


class ProjectSourceError(DirectoryGrantError):
    """A project source setting was refused; the text says what failed, why it matters and what to do."""


# ====================================================================================================== project_roots
@dataclass(frozen=True)
class ProjectRoot:
    """One folder a person may add a project from, and who may: ``allowed`` is ``"everyone"`` or the tuple of account ids."""
    path: str
    allowed: str | tuple[str, ...]

    def to_fact(self) -> dict[str, Any]:
        return {"path": self.path, "allowed": self.allowed if isinstance(self.allowed, str) else list(self.allowed)}


def _root_label(index: int) -> str:
    return f"controller config {ROOTS_KEY}[{index}]"


EXAMPLE_ROOT = f'{{"path": "{WORDS.example}", "allowed": "everyone"}}'


def check_allowed(value: Any, label: str) -> str | tuple[str, ...]:
    """``"everyone"`` or a non-empty list of distinct account ids (text).  Whether the accounts exist is judged where the setting is changed."""
    if value == EVERYONE:
        return EVERYONE
    if not isinstance(value, list) or not value:
        raise ProjectSourceError(f'{label} "allowed" must be "everyone" or a non-empty list of account ids, because an entry that allows nobody could never be used. {dg.REPAIR_NEXT}')
    if len(value) > MAX_ACCOUNTS:
        raise ProjectSourceError(f'{label} "allowed" lists more than {MAX_ACCOUNTS} accounts. Use "everyone" or a shorter list.')
    seen: list[str] = []
    for account in value:
        if not isinstance(account, str) or not account.strip() or account != account.strip() or len(account) > MAX_ACCOUNT or any(not char.isprintable() for char in account):
            raise ProjectSourceError(f'{label} "allowed" must list account ids as text. {dg.REPAIR_NEXT}')
        if account in seen:
            raise ProjectSourceError(f'{label} "allowed" lists {account!r} twice. List each account once.')
        seen.append(account)
    return tuple(seen)


def load_roots(value: Any, *, protected: Sequence[tuple[str, str, bool]]) -> tuple[ProjectRoot, ...]:
    """``project_roots`` from controller.json: absent or empty means none.  Raises ``ProjectSourceError`` naming the key and the entry at fault.  ``protected`` is the list ``directory_grants.load_roots`` takes."""
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ProjectSourceError(f"controller config {ROOTS_KEY} must be a list of entries such as {EXAMPLE_ROOT}, or [] for none.")
    if len(value) > MAX_ROOTS:
        raise ProjectSourceError(f"controller config {ROOTS_KEY} lists more than {MAX_ROOTS} folders. Keep only the folders people really add projects from.")
    guarded = dg.guard_list(protected)
    found: list[tuple[ProjectRoot, tuple[str, ...]]] = []
    for index, entry in enumerate(value):
        label = _root_label(index)
        if not isinstance(entry, dict):
            raise ProjectSourceError(f"{label} must be an entry such as {EXAMPLE_ROOT}. {dg.REPAIR_NEXT}")
        unknown = sorted(str(key) for key in entry if key not in ROOT_KEYS)
        if unknown:
            raise ProjectSourceError(f"{label} has {', '.join(unknown)}, which is not a setting of an entry (only path and allowed are). {dg.REPAIR_NEXT}")
        if "path" not in entry or "allowed" not in entry:
            raise ProjectSourceError(f'{label} needs both "path" and "allowed" ("everyone", or the list of account ids that may add projects from it). {dg.REPAIR_NEXT}')
        allowed = check_allowed(entry["allowed"], label)
        try:
            parts = dg.validate_root_path(entry["path"], label, guarded, WORDS)
        except DirectoryGrantError as exc:
            raise ProjectSourceError(str(exc)) from None
        path = entry["path"]
        _require_owner(path, label)
        for other, other_parts in found:
            if dg.related(parts, other_parts):
                words = "is listed twice" if parts == other_parts else f"lies above or below {other.path!r}"
                raise ProjectSourceError(f"{label} ({path!r}) {words}. Folders must not overlap, so that who may add from a folder is never in doubt. List each folder once, apart from the others.")
        found.append((ProjectRoot(path, allowed), parts))
    return tuple(item for item, _ in found)


def _require_owner(path: str, label: str) -> None:
    """The folder must belong to the account the controller runs as: a folder owned by someone else could be changed by them between the check and the add."""
    try:
        owner = os.lstat(path).st_uid
    except OSError as exc:
        raise ProjectSourceError(f"{label} ({path!r}) could not be examined ({exc.strerror or 'error'}). {dg.REPAIR_NEXT}") from None
    if owner != os.geteuid():
        raise ProjectSourceError(f"{label} ({path!r}) is not owned by the account the controller runs as, so someone else could change it between the check and the add. "
                                 "Choose a folder the controller's account owns, or change its owner.")


# ====================================================================================================== project_git_hosts
@dataclass(frozen=True)
class GitHost:
    """One approved Git host: its canonical (scheme, host, port), its provider, the credential profile names it may use (``none`` for public access) and the extra networks it may be reached on."""
    scheme: str
    host: str
    port: int
    provider: str
    profiles: tuple[str, ...]
    allowed_networks: tuple[str, ...] = ()

    @property
    def key(self) -> tuple[str, str, int]:
        return (self.scheme, self.host, self.port)

    def to_fact(self) -> dict[str, Any]:
        return {"scheme": self.scheme, "host": self.host, "port": self.port, "provider": self.provider, "profiles": list(self.profiles), "allowed_networks": list(self.allowed_networks)}


def _host_label(index: int) -> str:
    return f"controller config {HOSTS_KEY}[{index}]"


def canonical_host(scheme: Any, host: Any, port: Any = None) -> tuple[str, str, int]:
    """The one canonical form of a Git host: ``(scheme, host, port)``.  The scheme is ``https`` or ``ssh``; the host is lower case, an IDNA (ASCII) name or an IP literal in its shortest form without brackets;
    the port is the default (443 for https, 22 for ssh) when none is given.  Refused: an empty host, user information, a path, query or fragment, and an IP literal with a zone.
    This tuple must match Lane D's D6r tuple at the join, so a remote read from a checkout and an approved host compare equal."""
    if not isinstance(scheme, str) or scheme.strip().lower() not in SCHEMES:
        raise ProjectSourceError("A Git host's scheme must be https or ssh, because the controller reaches Git hosts only by those two. Give https or ssh.")
    scheme = scheme.strip().lower()
    if not isinstance(host, str) or not host.strip():
        raise ProjectSourceError("A Git host needs an address such as git.example.test, and none was given. Give the host's name.")
    text = host.strip()
    if any(char in text for char in "@/\\?#") or any(char.isspace() or ord(char) < 32 for char in text):
        raise ProjectSourceError(f"{text[:80]!r} is not a plain host address: it holds user information (user@), a path, a query or a space. A login name or password in an approved host would end up in records. "
                                 "Give only the host, for example git.example.test.")
    if "%" in text:
        raise ProjectSourceError(f"{text[:80]!r} is an address with a zone (%), which names a network card on this machine, not a host. Give the host's name or its plain address.")
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    name: str
    if ":" in text:
        try:
            name = str(ipaddress.IPv6Address(text))
        except ValueError:
            raise ProjectSourceError(f"{text[:80]!r} is not a valid address. Give the host's name such as git.example.test, with the port separately.") from None
    else:
        try:
            name = str(ipaddress.IPv4Address(text))
        except ValueError:
            name = _dns_name(text)
    if port is None:
        number = DEFAULT_PORTS[scheme]
    elif isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ProjectSourceError(f"{str(port)[:20]!r} is not a port. A port is a whole number from 1 to 65535; leave it out for the default ({DEFAULT_PORTS[scheme]}).")
    else:
        number = port
    return scheme, name, number


def _dns_name(text: str) -> str:
    name = text.rstrip(".") if text.endswith(".") and len(text) > 1 else text
    try:
        ascii_name = name.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ProjectSourceError(f"{text[:80]!r} is not a valid host name. Give a name such as git.example.test.") from None
    labels = ascii_name.split(".")
    if len(ascii_name) > 253 or any(not _LABEL.fullmatch(label) for label in labels):
        raise ProjectSourceError(f"{text[:80]!r} is not a valid host name (letters, digits and hyphens in dot-separated parts). Give a name such as git.example.test.")
    return ascii_name


def parse_host_text(text: Any, scheme: str | None = None) -> tuple[str, str, int]:
    """A Git host as typed: a URL such as ``ssh://git.example.test:2222`` or a bare ``host[:port]`` (https unless ``scheme`` says otherwise).  Returns the canonical tuple."""
    value = text.strip() if isinstance(text, str) else ""
    if not value:
        raise ProjectSourceError("A Git host needs an address such as git.example.test, and none was given. Give the host's name or its URL.")
    if "://" in value:
        try:
            parts = urlsplit(value)
            port = parts.port
        except ValueError:
            raise ProjectSourceError(f"{value[:80]!r} is not a valid address. Give it as https://git.example.test or ssh://git.example.test:2222.") from None
        if parts.username is not None or parts.password is not None or "@" in parts.netloc:
            raise ProjectSourceError(f"{value[:80]!r} holds user information (user@ or a password). A login name or password in an approved host would end up in records. Give only the host.")
        if parts.path not in ("", "/") or parts.query or parts.fragment:
            raise ProjectSourceError(f"{value[:80]!r} holds a path, query or fragment. A host is approved as a whole, not one repository. Give only scheme://host[:port].")
        return canonical_host(parts.scheme, parts.hostname or "", port)
    host, port_text = value, None
    if value.count(":") == 1 and not value.startswith("["):
        host, port_text = value.split(":")
    elif value.startswith("[") and "]:" in value:
        host, port_text = value[:value.index("]:") + 1], value[value.index("]:") + 2:]
    port = None
    if port_text is not None:
        if not port_text.isdigit():
            raise ProjectSourceError(f"{value[:80]!r} has a port that is not a number. Give host:port such as git.example.test:2222, or just the host.")
        port = int(port_text)
    return canonical_host(scheme or "https", host, port)


_FORBIDDEN_V4 = tuple(ipaddress.ip_network(item) for item in ("127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/32", "224.0.0.0/4", "240.0.0.0/4"))     # (240/4 holds the reserved block and 255.255.255.255)
_FORBIDDEN_V6 = tuple(ipaddress.ip_network(item) for item in ("::1/128", "fe80::/10", "::/128", "ff00::/8")) + tuple(
    ipaddress.IPv6Network((int(ipaddress.IPv6Address("::ffff:0:0")) | int(net.network_address), 96 + net.prefixlen)) for net in _FORBIDDEN_V4)     # (the same IPv4 ranges written as IPv4-mapped IPv6)


def check_network(text: Any, label: str) -> str:
    """One allowed network in its canonical CIDR form.  Refused: text that is not a CIDR, and any network that overlaps loopback, link-local (169.254.0.0/16 with the metadata address, fe80::/10), the
    unspecified address, multicast, reserved or broadcast (240.0.0.0/4): these are never reachable for a project, so a network that contains them could only be a mistake."""
    if not isinstance(text, str) or not text.strip():
        raise ProjectSourceError(f"{label} needs a network such as 10.1.2.0/24. Give it in that form, or leave the list empty to allow public addresses only.")
    try:
        network = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        raise ProjectSourceError(f"{str(text)[:60]!r} is not a network. Give it as an address and a length, such as 10.1.2.0/24 or 2001:db8::/48.") from None
    forbidden = _FORBIDDEN_V4 if network.version == 4 else _FORBIDDEN_V6
    if any(network.overlaps(item) for item in forbidden):
        raise ProjectSourceError(f"{str(network)} contains addresses that are never allowed for a project (this machine itself, link-local addresses including 169.254.169.254, the unspecified address, multicast, reserved or broadcast). "
                                 "Such addresses can reach services that were never meant to be a Git host. Give a narrower network that avoids them, such as 10.1.2.0/24.")
    return str(network)


# PX-1h-4a-i (contract F8r4): the empty default is decided by the pinned IANA special-purpose registry table (``iana_special``), longest prefix first; ``is_global`` is not consulted.
_SPECIAL = tuple((ipaddress.ip_network(prefix), reachable) for prefix, reachable in iana_special.RECORDS)
_GLOBAL_UNICAST_V6 = ipaddress.ip_network("2000::/3")     # IPv6 is allowed by default only here (no registry match inside it means unassigned or ordinary global unicast)


def _default_allowed(parsed: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """The empty-default rule for one address: the longest matching registry prefix decides (192.0.0.9/32 is reachable inside 192.0.0.0/24, which is not); IPv6 must also be inside 2000::/3
    (so 64:ff9b::/96, which the registry lists as reachable, and site-local fec0::/10, which it does not list, are refused); no match allows IPv4 and any 2000::/3 IPv6."""
    if parsed.version == 6 and parsed not in _GLOBAL_UNICAST_V6:
        return False
    best: tuple[int, bool] | None = None
    for network, reachable in _SPECIAL:
        if network.version == parsed.version and parsed in network and (best is None or network.prefixlen > best[0]):
            best = (network.prefixlen, reachable)
    return True if best is None else best[1]


def address_allowed(address: str, allowed_networks: Sequence[str]) -> bool:
    """PX-1h r2 S7 (enforced at use by PX-1h-4): may the controller connect to this one resolved address for a host with these ``allowed_networks``?

    Fail-closed classification: an IPv4-mapped IPv6 address is judged as its IPv4 address; an address in the never-allowed ranges (loopback, link-local with the metadata address, unspecified,
    multicast, reserved and broadcast) is refused even inside a listed network; with listed networks the address must be inside one of them; with none (the default) the pinned IANA
    special-purpose registry snapshot (``iana_special``) decides: the longest matching prefix must say globally reachable, an address with no entry is allowed (IPv4) or must be inside 2000::/3
    (IPv6).  Text that is not an address is refused.
    """
    try:
        parsed = ipaddress.ip_address(str(address).strip())
    except ValueError:
        return False
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    if any(parsed in item for item in (_FORBIDDEN_V4 if parsed.version == 4 else _FORBIDDEN_V6)):
        return False
    if allowed_networks:
        return any(parsed in ipaddress.ip_network(item, strict=False) for item in allowed_networks if ipaddress.ip_network(item, strict=False).version == parsed.version)
    return _default_allowed(parsed)


def check_profiles(value: Any, label: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise ProjectSourceError(f'{label} needs at least one credential profile name (or "{NO_PROFILE}" for a host that needs no sign-in), because a host with no profile could never be used. {dg.REPAIR_NEXT}')
    if len(value) > MAX_PROFILES:
        raise ProjectSourceError(f"{label} lists more than {MAX_PROFILES} profiles. Keep only the ones this host needs.")
    seen: list[str] = []
    for name in value:
        if not isinstance(name, str) or not PROFILE_NAME.fullmatch(name):
            raise ProjectSourceError(f'{label} has the profile name {str(name)[:60]!r}, which is not allowed. A profile name is lower-case letters, digits, "." "_" or "-" (up to 64, starting with a letter or digit), or "{NO_PROFILE}".')
        if name not in seen:
            seen.append(name)
    return tuple(seen)


def check_networks(value: Any, label: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ProjectSourceError(f"{label} must be a list of networks such as [\"10.1.2.0/24\"], or [] for public addresses only. {dg.REPAIR_NEXT}")
    if len(value) > MAX_NETWORKS:
        raise ProjectSourceError(f"{label} lists more than {MAX_NETWORKS} networks. Use a wider network that avoids the addresses that are never allowed.")
    out: list[str] = []
    for item in value:
        network = check_network(item, label)
        if network not in out:
            out.append(network)
    return tuple(out)


def build_host(scheme: Any, host: Any, port: Any, provider: Any, profiles: Any, allowed_networks: Any, label: str) -> GitHost:
    """One host entry, checked.  ``label`` names the entry in a refusal."""
    canonical = canonical_host(scheme, host, port)
    providers = provider_names()
    if provider not in providers:
        raise ProjectSourceError(f"{label} provider {str(provider)[:40]!r} is not one of {' or '.join(providers)}. The provider says how the host's repository addresses are read. Give {' or '.join(providers)}.")
    return GitHost(*canonical, provider, check_profiles(profiles, label), check_networks(allowed_networks, label))


def load_git_hosts(value: Any) -> tuple[GitHost, ...]:
    """``project_git_hosts`` from controller.json: absent or empty means none.  Raises ``ProjectSourceError`` naming the key and the entry at fault."""
    if value is None:
        return ()
    example = '{"scheme": "https", "host": "git.example.test", "provider": "gitlab", "profiles": ["none"]}'
    if not isinstance(value, list):
        raise ProjectSourceError(f"controller config {HOSTS_KEY} must be a list of entries such as {example}, or [] for none.")
    if len(value) > MAX_HOSTS:
        raise ProjectSourceError(f"controller config {HOSTS_KEY} lists more than {MAX_HOSTS} hosts. Keep only the hosts projects really come from.")
    found: list[GitHost] = []
    for index, entry in enumerate(value):
        label = _host_label(index)
        if not isinstance(entry, dict):
            raise ProjectSourceError(f"{label} must be an entry such as {example}. {dg.REPAIR_NEXT}")
        unknown = sorted(str(key) for key in entry if key not in HOST_KEYS)
        if unknown:
            raise ProjectSourceError(f"{label} has {', '.join(unknown)}, which is not a setting of a host entry (only {', '.join(sorted(HOST_KEYS))} are). {dg.REPAIR_NEXT}")
        for need in ("scheme", "host", "provider", "profiles"):
            if need not in entry:
                raise ProjectSourceError(f'{label} needs "{need}". {dg.REPAIR_NEXT}')
        item = build_host(entry["scheme"], entry["host"], entry.get("port"), entry["provider"], entry["profiles"], entry.get("allowed_networks", []), label)
        if any(other.key == item.key for other in found):
            raise ProjectSourceError(f"{label} ({item.scheme}://{item.host}:{item.port}) is listed twice. A host is approved once, so that its profiles are never in doubt. List it once.")
        found.append(item)
    return tuple(found)


# ====================================================================================================== project_size_cap_mib
def check_size_cap(value: Any) -> int:
    """The size cap as a whole number of MiB from 1 to 102400.  Raises ``ProjectSourceError``."""
    if isinstance(value, bool) or not isinstance(value, int) or not SIZE_MIN <= value <= SIZE_MAX:
        raise ProjectSourceError(f"{SIZE_KEY} must be a whole number of MiB from {SIZE_MIN} to {SIZE_MAX}; {SIZE_DEFAULT} unless changed. It limits how large an added project may be, so it is never unlimited.")
    return value
