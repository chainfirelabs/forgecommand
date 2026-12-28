"""The metadata-only adapter read path (PX-1f-2): the two web reads never import, execute or instantiate adapter code.

``AdapterLifecycle`` is built on loaded adapters: the allowlist's modules are executed and their objects instantiated.  That is right for ``adapter.enable`` and the command line, but a
read must not run anything an allowlist names.  ``MetadataAdapterLifecycle`` answers the same questions from facts that need no code:

* the database (profiles, events, conformance, Fleet and qualification), exactly as ``AdapterLifecycle`` reads them;
* the allowlist entries (a JSON file, parsed and never run), for the implementation id, kind and protocol of each implementation;
* each module file's bytes, read and hashed against its pin (``_verify_module``: nothing is imported), which is the ``module_sha256`` the loaded record would carry;
* the compiled-in built-in registry (the product's own code) for built-in implementations.

Where the loaded path would also check what the module's code says about itself (its own descriptor, ``supports_offline``, a profile kind's extra rules), this path does not, so a read plan can
show an adapter that ``adapter.enable`` will still refuse.  ``adapter.enable`` recomputes the plan with loaded code and refuses a digest mismatch, so a read can never enable anything.
The selections returned here carry no implementation object and must never be used to run a job.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from .adapter_allowlist import (ALLOWLIST_RELATIVE_PATH, AllowlistEntry, LoadedImplementation, _verify_module, package_root, read_allowlist)
from .adapter_contracts import AdapterConformanceDescriptor, builtin_registry, structural_registry
from .adapter_lifecycle import AdapterLifecycle
from .database import Database
from .errors import ConfigurationError


@dataclass(frozen=True)
class _MetadataLoaded:
    """Stands where ``LoadedAdapters`` stands for the read-only methods: only the allowlisted ids are used (``status``)."""

    loaded: dict[str, AllowlistEntry]


class _NotLoaded:
    """The placeholder for an implementation object that was deliberately not loaded."""

    def __repr__(self) -> str:
        return "<adapter code not loaded>"


_NOT_LOADED = _NotLoaded()


class MetadataAdapterLifecycle(AdapterLifecycle):
    """The read-only lifecycle view: ``status``, ``enable_plan`` and ``select`` from records, the allowlist file and module byte digests.  No enable, disable, remove, register or conformance."""

    def __init__(self, database: Database, entries: tuple[AllowlistEntry, ...], digests: dict[str, tuple[str, bool]]):
        self.db = database
        self._entries = {entry.implementation_id: entry for entry in entries}
        self._digests = digests
        self.loaded = _MetadataLoaded(dict(self._entries))      # type: ignore[assignment]
        self.registry = structural_registry()      # replay validation only: shape and digests; kind rules ran when the profile was registered

    @classmethod
    def from_root(cls, database: Database, root: str | Path) -> "MetadataAdapterLifecycle":
        """Read ``<root>/config/adapters.json`` and hash every pinned module file (a mismatch or a missing file is refused, as when loading); nothing is imported."""
        entries = read_allowlist(Path(root) / ALLOWLIST_RELATIVE_PATH)
        package = package_root().resolve()
        digests: dict[str, tuple[str, bool]] = {}
        for entry in entries:
            proof = _verify_module(entry, package)
            digests[entry.implementation_id] = (proof.digest, proof.shipped)
        return cls(database, entries, digests)

    def _loaded_for(self, profile: Any, profile_type: str) -> tuple[LoadedImplementation, Any]:
        kind_of_profile: Literal["assistant", "runtime"] = "assistant" if profile_type == "assistant" else "runtime"
        payload = profile.envelope.payload
        kind, protocol = payload["adapter_kind"], payload["adapter_protocol"]
        builtin = builtin_registry()
        descriptor: AdapterConformanceDescriptor | None = None
        try:
            descriptor = builtin._implementation_for(kind_of_profile, kind, protocol)      # noqa: SLF001 - the compiled-in catalog is the product's own code
        except ConfigurationError:
            matches = [entry for entry in self._entries.values() if entry.profile_type == kind_of_profile and entry.adapter_kind == kind and entry.protocol == protocol]
            if len(matches) > 1:
                raise ConfigurationError("adapter allowlist names more than one implementation for this profile")      # fail closed: the first match must not decide
            if matches:
                entry = matches[0]
                descriptor = AdapterConformanceDescriptor(entry.implementation_id, kind_of_profile, kind, protocol, entry.operations, False)
        if descriptor is None:
            raise ConfigurationError("adapter profile has no compiled-in implementation")
        entry_or_none = self._entries.get(descriptor.implementation_id)
        if entry_or_none is None:
            raise ConfigurationError(f"Adapter implementation {descriptor.implementation_id!r} is not on the adapter allowlist, so it cannot be used.")
        digest, shipped = self._digests[descriptor.implementation_id]
        is_builtin = True
        try:
            builtin.descriptor(descriptor.implementation_id)
        except ConfigurationError:
            is_builtin = False
        implementation: Any = _NOT_LOADED
        if is_builtin:
            try:
                builtin.compiled_for_id(descriptor.implementation_id)
            except ConfigurationError:
                implementation = descriptor      # a catalog entry with no compiled object: the enable path refuses it, so the read does too
        return LoadedImplementation(entry_or_none, digest, shipped, is_builtin, implementation), descriptor

    def probe(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:      # pragma: no cover - guard
        raise ConfigurationError("the read-only adapter view does not probe")

    def register(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:      # pragma: no cover - guard
        raise ConfigurationError("the read-only adapter view cannot register")

    def enable(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:      # pragma: no cover - guard
        raise ConfigurationError("the read-only adapter view cannot enable")

    def restart(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:      # pragma: no cover - guard
        raise ConfigurationError("the read-only adapter view cannot restart an adapter")

    def _terminal_event(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:      # pragma: no cover - guard
        raise ConfigurationError("the read-only adapter view cannot change an adapter")

    def conformance_plan(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:      # pragma: no cover - guard
        raise ConfigurationError("the read-only adapter view builds no conformance plan")

    def conformance_run(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:      # pragma: no cover - guard
        raise ConfigurationError("the read-only adapter view runs no conformance check")
