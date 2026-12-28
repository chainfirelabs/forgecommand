"""The adapter allowlist: the only way an implementation can enter the registry.

``config/adapters.json`` lists every implementation the controller may load.
Nothing is discovered: no entry points, no directory scans, no import of a name
that is not listed.  An entry for a module outside the shipped ``forgecommand``
package must pin the module file's SHA-256; the digest is computed from the
exact bytes that are then compiled, so a file that changes between the check
and the import cannot be the file that runs.  Refusals are plain-language and
happen before the module's code is executed.

This module deliberately knows no provider, model, or runtime name.
"""
from __future__ import annotations

import hashlib
import importlib
import inspect
import json
import os
import re
import sys
import threading
import types
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .adapter_contracts import (
    ASSISTANT_PROTOCOL, RUNTIME_PROTOCOL, AdapterConformanceDescriptor, AdapterImplementation, AdapterRegistry,
    ProfileRules, _RUNTIME_OPERATIONS, builtin_registry,
)
from .errors import ConfigurationError

ALLOWLIST_SCHEMA_VERSION = "1.0"
ALLOWLIST_RELATIVE_PATH = Path("config") / "adapters.json"
MACHINE_PROTOCOL = "machine-adapter-v1"
MACHINE_OPERATIONS = ("readiness", "launch", "inspect", "request_stop", "describe_result", "fetch_result_artifact")
_PROFILE_TYPES = ("assistant", "runtime", "machine")
_REQUIRED_FIELDS = frozenset({"implementation_id", "module", "attribute", "module_sha256", "profile_type", "adapter_kind", "protocol", "operations"})
# ``local`` (FC-32.3) says the entry's route runs entirely on hardware the operator controls (no cloud connection).  It is an explicit statement by whoever writes the allowlist, never inferred from
# ``offline_capable`` or from anything the adapter reports; it defaults to false, so an existing allowlist keeps its meaning.  The capability registry's "local image analysis" is an allowlisted kind
# that takes images AND is marked local.
_OPTIONAL_FIELDS = frozenset({"local"})
_ENTRY_FIELDS = _REQUIRED_FIELDS | _OPTIONAL_FIELDS
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_MODULE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
_ATTRIBUTE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_MAX_ALLOWLIST_BYTES = 262144
_MAX_MODULE_BYTES = 4 * 1024 * 1024
_MAX_ENTRIES = 64
PACKAGE_NAME = "forgecommand"


def package_root() -> Path:
    return Path(__file__).resolve().parent


@dataclass(frozen=True)
class AllowlistEntry:
    implementation_id: str
    module: str
    attribute: str
    module_sha256: str | None
    profile_type: str
    adapter_kind: str
    protocol: str
    operations: tuple[str, ...]
    local: bool = False

    def to_object(self) -> dict[str, Any]:
        """The entry as the allowlist digest sees it.  ``local`` appears only when it is true, so the digest of an allowlist that never mentions it is what it always was."""
        return {"implementation_id": self.implementation_id, "module": self.module, "attribute": self.attribute,
                "module_sha256": self.module_sha256, "profile_type": self.profile_type,
                "adapter_kind": self.adapter_kind, "protocol": self.protocol, "operations": list(self.operations), **({"local": True} if self.local else {})}


@dataclass(frozen=True)
class LoadedImplementation:
    """One resolved allowlist entry; ``module_sha256`` is the digest actually verified (None for shipped modules)."""

    entry: AllowlistEntry
    module_sha256: str | None
    shipped: bool
    builtin: bool
    implementation: Any


@dataclass(frozen=True)
class LoadedAdapters:
    registry: AdapterRegistry
    loaded: Mapping[str, LoadedImplementation]
    machine_adapters: tuple[LoadedImplementation, ...]

    def get(self, implementation_id: str) -> LoadedImplementation:
        try:
            return self.loaded[implementation_id]
        except KeyError as exc:
            raise ConfigurationError(
                f"Adapter implementation {implementation_id!r} is not on the adapter allowlist, so it cannot be used. "
                f"Review its module file, then allow it with: forgecommand adapter allow --id {implementation_id} --module MODULE --attribute ATTRIBUTE --type assistant|runtime|machine --kind KIND --plan "
                "(ForgeCommand computes the module's SHA-256 for you and runs nothing from the module), and try again."
            ) from exc


def allow_command(entry: "AllowlistEntry", *, replace: bool = True) -> str:
    """The exact ``forgecommand adapter allow`` command that writes ``entry``'s identity (and a fresh pin, for a module outside the shipped package), as a plan."""
    return (f"forgecommand adapter allow --id {entry.implementation_id} --module {entry.module} --attribute {entry.attribute} --type {entry.profile_type} --kind {entry.adapter_kind}"
            + (" --local" if entry.local else "") + (" --replace" if replace else "") + " --plan")


def _refuse(entry_id: str, detail: str, *, fix: str) -> ConfigurationError:
    return ConfigurationError(f"Adapter {entry_id!r} was not loaded: {detail}. {fix}")


def parse_allowlist(value: Any) -> tuple[AllowlistEntry, ...]:
    """Exact-field validation of the allowlist document; no import happens here."""
    if not isinstance(value, dict) or set(value) != {"schema_version", "implementations"}:
        raise ConfigurationError("config/adapters.json must be an object with exactly 'schema_version' and 'implementations'")
    if value["schema_version"] != ALLOWLIST_SCHEMA_VERSION:
        raise ConfigurationError(f"config/adapters.json schema_version must be {ALLOWLIST_SCHEMA_VERSION!r}")
    items = value["implementations"]
    if not isinstance(items, list) or len(items) > _MAX_ENTRIES:
        raise ConfigurationError(f"config/adapters.json 'implementations' must be a list of at most {_MAX_ENTRIES} entries")
    entries: list[AllowlistEntry] = []
    seen: set[str] = set()
    for index, item in enumerate(items):
        label = f"config/adapters.json implementations[{index}]"
        if not isinstance(item, dict) or not _REQUIRED_FIELDS <= set(item) <= _ENTRY_FIELDS:
            missing = sorted(_REQUIRED_FIELDS - set(item)) if isinstance(item, dict) else sorted(_REQUIRED_FIELDS)
            extra = sorted(set(item) - _ENTRY_FIELDS) if isinstance(item, dict) else []
            raise ConfigurationError(f"{label} must have these fields {sorted(_REQUIRED_FIELDS)} and may have {sorted(_OPTIONAL_FIELDS)} (missing {missing}, unexpected {extra})")
        if "local" in item and not isinstance(item["local"], bool):
            raise ConfigurationError(f"{label}.local must be true or false (true says this route runs only on hardware you control; leave it out for false)")
        for name in ("implementation_id", "module", "attribute", "profile_type", "adapter_kind", "protocol"):
            if not isinstance(item[name], str):
                raise ConfigurationError(f"{label}.{name} must be text")
        if not _ID.fullmatch(item["implementation_id"]) or not _ID.fullmatch(item["adapter_kind"]) or not _ID.fullmatch(item["protocol"]):
            raise ConfigurationError(f"{label} implementation_id, adapter_kind, and protocol must be stable identifiers")
        if not _MODULE.fullmatch(item["module"]) or not _ATTRIBUTE.fullmatch(item["attribute"]):
            raise ConfigurationError(f"{label}.module must be a dotted module name and .attribute a plain name")
        if item["profile_type"] not in _PROFILE_TYPES:
            raise ConfigurationError(f"{label}.profile_type must be one of {list(_PROFILE_TYPES)}")
        digest = item["module_sha256"]
        if digest is not None and (not isinstance(digest, str) or not _DIGEST.fullmatch(digest)):
            raise ConfigurationError(f"{label}.module_sha256 must be null or a lowercase SHA-256 digest")
        operations = item["operations"]
        if not isinstance(operations, list) or not operations or any(not isinstance(op, str) for op in operations) or len(set(operations)) != len(operations):
            raise ConfigurationError(f"{label}.operations must be a non-empty list of unique operation names")
        expected_protocol, expected_operations = _contract(item["profile_type"])
        if item["protocol"] != expected_protocol or tuple(operations) != expected_operations:
            raise ConfigurationError(
                f"{label} protocol/operations do not match the {item['profile_type']} adapter contract "
                f"({expected_protocol}: {list(expected_operations)})")
        if item["implementation_id"] in seen:
            raise ConfigurationError(f"{label}.implementation_id {item['implementation_id']!r} is listed twice")
        seen.add(item["implementation_id"])
        entries.append(AllowlistEntry(item["implementation_id"], item["module"], item["attribute"], digest,
                                      item["profile_type"], item["adapter_kind"], item["protocol"], tuple(operations), item.get("local", False)))
    return tuple(entries)


def _contract(profile_type: str) -> tuple[str, tuple[str, ...]]:
    if profile_type == "assistant":
        return ASSISTANT_PROTOCOL, ("complete", "cancel", "telemetry")
    if profile_type == "runtime":
        return RUNTIME_PROTOCOL, _RUNTIME_OPERATIONS
    return MACHINE_PROTOCOL, MACHINE_OPERATIONS


profile_contract = _contract     # the public name for the protocol and operations a profile type must carry (``forgecommand adapter allow`` writes them)


def read_allowlist_bytes(path: str | Path) -> bytes | None:
    """The allowlist file's exact bytes (``None`` when it does not exist); it must be a regular file of a sane size, never a link.  Nothing is parsed or run."""
    target = Path(path)
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ConfigurationError(f"config/adapters.json at {target} cannot be opened safely ({exc.strerror}); it must be a regular file, not a link") from exc
    try:
        info = os.fstat(fd)
        if not os.path.isfile(f"/proc/self/fd/{fd}") or info.st_size > _MAX_ALLOWLIST_BYTES:
            raise ConfigurationError(f"config/adapters.json at {target} must be a regular file of at most {_MAX_ALLOWLIST_BYTES} bytes")
        return os.read(fd, _MAX_ALLOWLIST_BYTES + 1)
    finally:
        os.close(fd)


def read_allowlist(path: str | Path) -> tuple[AllowlistEntry, ...]:
    target = Path(path)
    data = read_allowlist_bytes(target)
    if data is None:
        return ()
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigurationError(f"config/adapters.json at {target} is not valid JSON: {exc}") from exc
    return parse_allowlist(value)


def _locate_shipped(module: str, root: Path) -> Path | None:
    parts = module.split(".")[1:]
    if not parts:
        return None
    base = root.joinpath(*parts)
    for candidate in (base.with_suffix(".py"), base / "__init__.py"):
        if candidate.is_file():
            resolved = candidate.resolve()
            try:
                resolved.relative_to(root)
            except ValueError:
                return None
            return resolved
    return None


def _locate_external(module: str) -> Path | None:
    parts = module.split(".")
    found: dict[Path, None] = {}
    for item in list(sys.path):
        if not isinstance(item, str) or not item:
            continue
        base = Path(item).joinpath(*parts)
        for candidate in (base.with_suffix(".py"), base / "__init__.py"):
            if candidate.is_file():
                found[candidate.resolve()] = None
    if len(found) > 1:
        raise ConfigurationError(f"module {module!r} resolves to more than one file on the import path; refusing to guess")
    return next(iter(found), None)


def _read_module_bytes(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if os.fstat(fd).st_size > _MAX_MODULE_BYTES:
            raise ConfigurationError("module file is larger than the allowed size")
        return os.read(fd, _MAX_MODULE_BYTES + 1)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class ModuleFile:
    """The file an allowlist entry's module resolves to, read but never run."""

    path: Path
    digest: str
    shipped: bool


def locate_module_file(module: str, root: Path | None = None) -> ModuleFile:
    """Find the file ``module`` names exactly as the loader does (a shipped name inside the shipped package, anything else on the import path), read its bytes and hash them.

    The module is never imported or executed.  A name that resolves to no file, or to more than one, is refused in plain words.
    """
    shipped = module == PACKAGE_NAME or module.startswith(PACKAGE_NAME + ".")
    if shipped:
        located = _locate_shipped(module, (root or package_root()).resolve())
        if located is None:
            raise ConfigurationError(f"module {module!r} is not a file inside the shipped {PACKAGE_NAME} package, so there is nothing to allow. Shipped adapters must name an existing module of this package")
    else:
        located = _locate_external(module)
        if located is None:
            raise ConfigurationError(f"module {module!r} was not found on the import path, so there is nothing to allow. Check the module name and that its directory is on PYTHONPATH")
    try:
        data = _read_module_bytes(located)
    except OSError as exc:
        raise ConfigurationError(f"the module file {located} cannot be read safely ({exc.strerror}); it must be a regular file") from exc
    return ModuleFile(located, hashlib.sha256(data).hexdigest(), shipped)


@dataclass(frozen=True)
class _VerifiedModule:
    """A module file whose bytes were read and checked against the pin, before any of its code runs."""

    path: Path
    data: bytes
    digest: str
    shipped: bool


def _verify_module(entry: AllowlistEntry, root: Path) -> _VerifiedModule:
    shipped_name = entry.module == PACKAGE_NAME or entry.module.startswith(PACKAGE_NAME + ".")
    if shipped_name:
        located = _locate_shipped(entry.module, root)
        if located is None:
            raise _refuse(entry.implementation_id, f"module {entry.module!r} is not a file inside the shipped {PACKAGE_NAME} package",
                          fix="Shipped adapters must name an existing module of this package")
        data = _read_module_bytes(located)
        digest = hashlib.sha256(data).hexdigest()
        if entry.module_sha256 is not None and entry.module_sha256 != digest:
            raise _refuse(entry.implementation_id, f"the pinned module_sha256 {entry.module_sha256} does not match the shipped file ({digest})",
                          fix=f"Nothing was imported. A shipped module needs no pin: run {allow_command(entry)} to rewrite the entry without one")
        return _VerifiedModule(located, data, digest, True)
    if entry.module_sha256 is None:
        raise _refuse(entry.implementation_id, f"module {entry.module!r} is outside the shipped {PACKAGE_NAME} package and has no module_sha256",
                      fix=f"Nothing was imported. Review the module file, then run {allow_command(entry)} (it computes the SHA-256 and runs nothing from the module)")
    located = _locate_external(entry.module)
    if located is None:
        raise _refuse(entry.implementation_id, f"module {entry.module!r} was not found on the import path",
                      fix="Nothing was imported. Check the module name and that its directory is on PYTHONPATH")
    data = _read_module_bytes(located)
    digest = hashlib.sha256(data).hexdigest()
    if digest != entry.module_sha256:
        raise _refuse(entry.implementation_id,
                      f"the module file {located} has SHA-256 {digest} but the allowlist pins {entry.module_sha256}",
                      fix=f"Nothing was imported. If you trust the changed file, review it, then run {allow_command(entry)} (it shows the old and new SHA-256 and runs nothing from the module)")
    return _VerifiedModule(located, data, digest, False)


def _private_alias(entry: AllowlistEntry, digest: str) -> str:
    # ``a-b`` and ``a_b`` sanitize to the same readable prefix, so the full implementation id is hashed in as well.
    readable = re.sub(r"[^A-Za-z0-9_]", "_", entry.implementation_id)[:48]
    identity = hashlib.sha256(entry.implementation_id.encode("utf-8")).hexdigest()[:12]
    return f"_forgecommand_allowlisted_{readable}_{identity}_{digest[:12]}"


def _same_file(actual: object, expected: Path) -> bool:
    try:
        return isinstance(actual, str) and Path(actual).resolve() == expected.resolve()
    except (OSError, RuntimeError, ValueError):
        return False


def _execute_module(entry: AllowlistEntry, verified: _VerifiedModule) -> types.ModuleType:
    """Run the verified bytes and prove the module that now answers to the name is the file that was hashed.

    Trust boundary: only the entry module's own bytes are pinned.  Modules it imports (the standard library, this
    package, and any other module on the import path) are trusted exactly as the rest of the installation is; an
    operator who needs those pinned must list them or vendor them into the pinned file.
    """
    if verified.shipped:
        module = importlib.import_module(entry.module)
        # A same-named module placed in ``sys.modules`` earlier, or an import path that resolves elsewhere, would
        # otherwise be returned in place of the hashed shipped file.
        if sys.modules.get(entry.module) is not module or not _same_file(getattr(module, "__file__", None), verified.path):
            raise _refuse(entry.implementation_id, f"the imported module {entry.module!r} is not the shipped file that was verified ({verified.path})",
                          fix="Nothing from it was used. Remove the shadowing module or stale bytecode and try again")
        return module
    # Execute exactly the bytes that were hashed, under a private alias so a
    # same-named module that is already imported is never reused or replaced.
    alias = _private_alias(entry, verified.digest)
    module = types.ModuleType(alias)
    module.__file__ = str(verified.path)
    sys.modules[alias] = module
    try:
        exec(compile(verified.data, str(verified.path), "exec"), module.__dict__)  # noqa: S102 - digest-pinned, allowlisted module
    except BaseException as exc:
        sys.modules.pop(alias, None)
        raise _refuse(entry.implementation_id, f"importing the verified module raised {type(exc).__name__}: {exc}",
                      fix=f"Fix the module, then run {allow_command(entry)} to pin the fixed file") from exc
    if sys.modules.get(alias) is not module or not _same_file(getattr(module, "__file__", None), verified.path):
        sys.modules.pop(alias, None)
        raise _refuse(entry.implementation_id, "the verified module replaced itself while it was being imported",
                      fix="Remove the code that rebinds the module or its __file__")
    return module


def _resolve_object(entry: AllowlistEntry, module: types.ModuleType) -> Any:
    try:
        target = getattr(module, entry.attribute)
    except AttributeError as exc:
        raise _refuse(entry.implementation_id, f"module {entry.module!r} has no attribute {entry.attribute!r}", fix="Check the attribute name") from exc
    if entry.profile_type == "machine":
        if inspect.isclass(target):
            target = target()
        elif not all(callable(getattr(target, name, None)) for name in entry.operations) and callable(target):
            target = target()
        missing = [name for name in entry.operations if not callable(getattr(target, name, None))]
        if missing:
            raise _refuse(entry.implementation_id, f"the machine adapter does not provide {missing}", fix="Implement every MachineAdapter operation")
        return target
    if inspect.isclass(target):
        target = target()
    descriptor = target if isinstance(target, AdapterConformanceDescriptor) else getattr(target, "descriptor", None)
    if not isinstance(descriptor, AdapterConformanceDescriptor):
        raise _refuse(entry.implementation_id, f"{entry.attribute!r} is neither a descriptor nor an implementation with a descriptor", fix="Point the entry at the implementation object")
    if (descriptor.implementation_id, descriptor.profile_type, descriptor.adapter_kind, descriptor.adapter_protocol, tuple(descriptor.operations)) != (
            entry.implementation_id, entry.profile_type, entry.adapter_kind, entry.protocol, entry.operations):
        raise _refuse(entry.implementation_id, "the implementation's own descriptor disagrees with its allowlist entry",
                      fix="The entry must describe exactly what the module provides")
    return target


_CACHE_LIMIT = 16
_CACHE_LOCK = threading.RLock()
_CACHE: dict[tuple[Any, ...], LoadedAdapters] = {}


def clear_adapter_cache() -> None:
    """Forget every loaded set (a test seam; a running controller never needs it, a changed digest is a new key)."""
    with _CACHE_LOCK:
        _CACHE.clear()


def _cache_key(entries: tuple[AllowlistEntry, ...], verified: list[_VerifiedModule], package: Path) -> tuple[Any, ...]:
    allowlist = hashlib.sha256(json.dumps([entry.to_object() for entry in entries], sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    return (str(package), allowlist, tuple(item.digest for item in verified))


def load_adapters(entries: tuple[AllowlistEntry, ...], *, base: AdapterRegistry | None = None, root: Path | None = None) -> LoadedAdapters:
    """Resolve every listed entry (and only those) into one registry.

    Entries whose implementation is already compiled in (the shipped built-ins)
    are checked for agreement with the built-in registry and not added twice.

    Every module file is read and checked against its pin on every call (cheap, and nothing executes until all pass).
    The expensive part, executing the modules and instantiating the adapters, happens once per process for each
    distinct (allowlist, module digests) key and the result is reused, so a review or lifecycle call never reloads
    adapters.  A changed allowlist entry or module byte is a different key and is loaded afresh.
    """
    package = (root or package_root()).resolve()
    verified = [_verify_module(entry, package) for entry in entries]
    key = _cache_key(entries, verified, package) if base is None else None
    if key is None:
        return _instantiate(entries, verified, base)
    with _CACHE_LOCK:
        cached = _CACHE.get(key)
        if cached is None:
            cached = _instantiate(entries, verified, None)
            while len(_CACHE) >= _CACHE_LIMIT:
                _CACHE.pop(next(iter(_CACHE)))
            _CACHE[key] = cached
        return cached


def _instantiate(entries: tuple[AllowlistEntry, ...], verified: list[_VerifiedModule], base: AdapterRegistry | None) -> LoadedAdapters:
    registry = base or builtin_registry()
    loaded: dict[str, LoadedImplementation] = {}
    additions: list[Any] = []
    rules: dict[tuple[str, str], ProfileRules] = {}
    machines: list[LoadedImplementation] = []
    for entry, proof in zip(entries, verified):
        builtin = False
        if entry.profile_type != "machine":
            try:
                existing = registry.descriptor(entry.implementation_id)
            except ConfigurationError:
                existing = None
            if existing is not None:
                builtin = True
        module = _execute_module(entry, proof)
        implementation = _resolve_object(entry, module)
        if builtin:
            descriptor = implementation if isinstance(implementation, AdapterConformanceDescriptor) else implementation.descriptor
            if descriptor != existing:
                raise _refuse(entry.implementation_id, "it reuses the ID of a built-in implementation with a different descriptor", fix="Choose a new implementation_id")
        record = LoadedImplementation(entry, proof.digest, proof.shipped, builtin, implementation)
        loaded[entry.implementation_id] = record
        if entry.profile_type == "machine":
            machines.append(record)
        elif not builtin:
            additions.append(implementation)
            declared = getattr(implementation, "profile_rules", None)
            if isinstance(declared, ProfileRules):
                rules[(entry.profile_type, entry.adapter_kind)] = declared
    return LoadedAdapters(registry.extend(additions, profile_rules=rules), loaded, tuple(machines))


def load_from_root(root: str | Path) -> LoadedAdapters:
    """Load ``<root>/config/adapters.json``.  A missing file means nothing beyond the built-ins."""
    return load_adapters(read_allowlist(Path(root) / ALLOWLIST_RELATIVE_PATH))
