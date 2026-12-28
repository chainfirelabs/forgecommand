"""Skill format adapters: how a stored skill package reaches an agent tool (FC-23.2, D-071, ECO-D-006).

A skill is stored once, in the format it was written in (``instruction-package``).  An agent tool receives it through a **format adapter**: a named, versioned, deterministic function from the
package's files to the files that are placed in the step's working copy.  Today every agent tool reads the same plain instruction files, so there is one adapter, ``identity``, which places the
package exactly as stored.  A future converter is one more entry in ``ADAPTERS`` with its own id, version and tests; nothing else changes.

* **An adapter is pure.**  ``transform(files)`` depends only on the paths and bytes it is given: no file, clock, randomness, environment or network.  It is called with the files in path order, so
  the order a package was assembled in never changes the result.
* **The output is judged, not trusted** (``apply``).  Whatever an adapter returns must still be a valid skill package: ``SKILL.md`` at the root, plain relative paths, UTF-8 text without NUL, within
  the package limits (``skill_store``), with no secret in any file.  An adapter may change, add or drop **Markdown files (``*.md``) only**.  Every other file of the input comes out byte-identical at
  the same path, and an adapter cannot add a file that is not Markdown: an approved script command (FC-23.1) may name any plain file name, not only ``*.py``, and is bound to the stored file's digest.
  A violation is refused with a plain reason that names the adapter and its version.
* **Fixtures are never placed (FC-23.3).**  ``prepare`` first drops every file under ``fixtures/`` (``placeable``), so the adapter, the frozen listing, the placement, the verification and the checks never see them.
* **A derived variant is the one other way a package reaches an agent tool (FC-24, D-073).**  ``variant_problems`` is the single rule for it: against the source package (after ``placeable``), only Markdown
  files may differ, every other file is byte-identical at the same path, no non-Markdown file is added, and ``SKILL.md`` is present.  ``prepare_variant`` places the variant's files (after ``placeable``)
  when that rule holds, with the same adapter record as the source and the variant's own output digest.  Nothing here makes a variant: that takes a request and a person's adoption (``skill_variants``).
* **One adapter per kind.**  ``for_kind`` returns exactly one adapter for a kind of agent tool, or raises ``NoAdapter`` (none, or ambiguously more than one: fail closed).
* **The output digest** (``output_digest``) is the SHA-256 of the canonical manifest of the output files, the same manifest form the skill store uses; for the identity adapter it equals the
  package digest.  Records keep (source digest, adapter id, adapter version, output digest), so a derived variant can always be traced to exactly what produced it.

This module reads and writes nothing.  No model, provider or product name appears here.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Callable, Mapping

from . import skill_store as store_module
from .errors import ConductorError
from .runtime import acp as acp_runtime
from .runtime import omp as pane_runtime

TEXT_SUFFIX = ".md"                  # (the only files an adapter may change, add or drop: an FC-23.1 approval may name any plain file name, and the interpreter runs it, so every other file is protected)
MAX_REASON_CHARS = 300


class NoAdapter(ConductorError):
    """No single format adapter is registered for a kind of agent tool."""


class AdapterRefused(ConductorError):
    """An adapter failed or produced files a skill package may not hold.  ``reason`` is plain words that name the adapter and its version."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class SkillAdapter:
    """``id`` and ``version`` name the adapter in every record; ``kinds`` are the agent-tool kinds it prepares skills for; ``transform`` is pure (see the module words)."""

    id: str
    version: int
    kinds: tuple[str, ...]
    transform: Callable[[Mapping[str, bytes]], Mapping[str, bytes]]

    @property
    def name(self) -> str:
        return f"{self.id}@{self.version}"


@dataclass(frozen=True)
class Prepared:
    """What an adapter made of a package: the adapter, the output files (path order) and their digest."""

    adapter: SkillAdapter
    files: dict[str, bytes]
    output_digest: str

    @property
    def record(self) -> dict[str, object]:
        return {"id": self.adapter.id, "version": self.adapter.version}


IDENTITY = SkillAdapter("identity", 1, (acp_runtime.RUNTIME_ADAPTER_ID, pane_runtime.RUNTIME_ADAPTER_ID), lambda files: dict(files))
ADAPTERS: tuple[SkillAdapter, ...] = (IDENTITY,)


def duplicate_kinds(registry: tuple[SkillAdapter, ...] | None = None) -> list[str]:
    """The kinds that more than one adapter of the registry claims (a programming error; an empty list is correct)."""
    seen: dict[str, int] = {}
    for adapter in (ADAPTERS if registry is None else registry):
        for kind in adapter.kinds:
            seen[kind] = seen.get(kind, 0) + 1
    return sorted(kind for kind, count in seen.items() if count > 1)


def for_kind(adapter_kind: str) -> SkillAdapter:
    """The one adapter that prepares skills for this kind of agent tool.  Raises ``NoAdapter`` for none, or for more than one (ambiguous)."""
    adapter_kind = pane_runtime.canonical_adapter_id(adapter_kind) or adapter_kind      # (ECO-D-252: a stored kind may carry the pane runtime's former id)
    found = [adapter for adapter in ADAPTERS if adapter_kind in adapter.kinds]
    if len(found) != 1:
        raise NoAdapter("no format adapter is registered for this kind of agent tool" if not found else "more than one format adapter claims this kind of agent tool")
    return found[0]


def output_digest(files: Mapping[str, bytes]) -> str:
    """The SHA-256 of the canonical manifest (path to file digest) of ``files``: the manifest form the skill store uses."""
    listing = {path: hashlib.sha256(bytes(files[path])).hexdigest() for path in files}
    return hashlib.sha256(store_module.SkillStore._manifest_bytes(listing)).hexdigest()


def _refused(adapter: SkillAdapter, why: str) -> AdapterRefused:
    return AdapterRefused(f"The format adapter {adapter.name} could not prepare this skill: {' '.join(why.split())[:MAX_REASON_CHARS]}")


def apply(adapter: SkillAdapter, files: Mapping[str, bytes]) -> dict[str, bytes]:
    """The adapter's output for a package, checked.  Raises ``AdapterRefused`` for a transform that fails or an output that breaks a rule (see the module words).  The same input always gives
    the same output, whatever order its files were assembled in."""
    ordered = {path: bytes(files[path]) for path in sorted(files)}
    try:
        produced = adapter.transform(dict(ordered))
    except Exception as exc:  # noqa: BLE001 - any failure of an adapter is a refusal, never a crash and never a half result
        raise _refused(adapter, f"it failed ({type(exc).__name__})") from None
    if not isinstance(produced, Mapping) or not all(isinstance(path, str) and isinstance(data, (bytes, bytearray)) for path, data in produced.items()):
        raise _refused(adapter, "it did not return files (paths with their bytes)")
    produced = {path: bytes(produced[path]) for path in sorted(produced)}
    try:
        checked = store_module.checked_files(produced)
    except store_module.SkillStoreRefused as exc:
        raise _refused(adapter, str(exc).replace(" Nothing was stored.", "")) from None
    protected = {path for path in ordered if not path.endswith(TEXT_SUFFIX)}
    for path in sorted(protected):
        if checked.get(path) != ordered[path]:
            raise _refused(adapter, f"it changed or dropped the file {store_module._echo(path, 60)}. An adapter may change Markdown (*.md) files only; every other file, such as a script, passes through unchanged.")
    for path in sorted(checked):
        if not path.endswith(TEXT_SUFFIX) and path not in protected:
            raise _refused(adapter, f"it added the file {store_module._echo(path, 60)}. An adapter may add Markdown (*.md) files only, never a script or any other file.")
    return dict(sorted(checked.items()))


def placeable(files: Mapping[str, bytes]) -> dict[str, bytes]:
    """The files of a package an agent tool may be given: everything except the fixtures (``fixtures/``, FC-23.3), which are kept in the package for the fixture checks and never placed, for any step.  A
    package with no fixtures is returned unchanged, so what was placed before is placed now, byte for byte.  Deterministic and pure; the filter runs before the adapter, so the frozen listing, the
    placement, the verification and the checks all see the same files."""
    return {path: data for path, data in files.items() if not store_module.is_fixture_path(path)}


def prepare(files: Mapping[str, bytes], adapter_kind: str) -> Prepared:
    """Choose the adapter for ``adapter_kind`` and apply it.  Raises ``NoAdapter`` or ``AdapterRefused``."""
    adapter = for_kind(adapter_kind)
    out = apply(adapter, placeable(files))
    return Prepared(adapter, out, output_digest(out))


def variant_problems(source: Mapping[str, bytes], variant: Mapping[str, bytes]) -> list[str]:
    """Why ``variant`` is not an allowed derived variant of ``source`` (empty when it is): the rule of FC-24, judged on both packages after ``placeable``.  Plain words, at most a few sentences.

    Only Markdown (``*.md``) files may differ, be added or be dropped.  Every other file of the source is in the variant, byte for byte at the same path, and the variant holds no other file that
    is not Markdown (an approved script command, FC-23.1, is bound to a file's digest, so a variant can never carry a different script).  ``SKILL.md`` must be present."""
    kept, offered = placeable(source), placeable(variant)
    problems: list[str] = []
    if store_module.REQUIRED_FILE not in offered:
        problems.append(f"it has no {store_module.REQUIRED_FILE} at its root")
    changed = sorted(path for path in kept if not path.endswith(TEXT_SUFFIX) and path in offered and offered[path] != kept[path])
    dropped = sorted(path for path in kept if not path.endswith(TEXT_SUFFIX) and path not in offered)
    added = sorted(path for path in offered if not path.endswith(TEXT_SUFFIX) and path not in kept)
    if changed:
        problems.append(f"it changes the file {store_module._echo(changed[0], 60)}, which is not Markdown (only Markdown (*.md) files may differ; every other file, such as a script, must be identical)")
    if dropped:
        problems.append(f"it leaves out the file {store_module._echo(dropped[0], 60)}, which is not Markdown (every file that is not Markdown must be kept, byte for byte)")
    if added:
        problems.append(f"it adds the file {store_module._echo(added[0], 60)}, which is not Markdown (a variant may add Markdown files only, never a script or any other file)")
    return problems


def prepare_variant(source: Mapping[str, bytes], variant: Mapping[str, bytes], adapter_kind: str) -> Prepared:
    """The files a step is given for a derived variant: the variant's files after ``placeable``, checked as a package, under the adapter registered for ``adapter_kind`` (the one the variant is
    linked to).  Raises ``NoAdapter``, or ``AdapterRefused`` (plain words that name the adapter and its version) when the variant rule or the package rules are broken."""
    adapter = for_kind(adapter_kind)
    problems = variant_problems(source, variant)
    if problems:
        raise _refused(adapter, f"the derived variant breaks the variant rule: {'; '.join(problems)}.")
    try:
        out = dict(sorted(store_module.checked_files(placeable(variant)).items()))
    except store_module.SkillStoreRefused as exc:
        raise _refused(adapter, str(exc).replace(" Nothing was stored.", "")) from None
    return Prepared(adapter, out, output_digest(out))
