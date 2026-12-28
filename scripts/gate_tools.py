#!/usr/bin/env python3
"""Check, before a gate run, that every tool the test suite silently skips on is present.

Many tests skip themselves when a tool is missing (ruff at the pinned version, helm, PyYAML, node, ...).
That is right on a developer's machine but wrong for a gate: a gate that skips the lint count or the Helm
render has not proved them.  This check names each required tool that is absent and exits 2, so the gate
fails with that name instead of passing with skips.

Some skips are genuinely optional (opt-in end-to-end proofs, or tools a gate host need not have).  They are
listed, never required, so the gate log says plainly which of them did not run.

    python3 scripts/gate_tools.py          # report; exit 0 when every required tool is present, else 2

``scripts/run_tests_parallel.py --require-tools`` runs the same check first and prints the optional list
at the end.
"""
from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import tomllib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def pinned_ruff_version(root: Path = ROOT) -> str:
    """The ruff version pyproject.toml pins (``[tool.ruff] required-version = "==X.Y.Z"``)."""
    with (root / "pyproject.toml").open("rb") as handle:
        return tomllib.load(handle)["tool"]["ruff"]["required-version"].removeprefix("==")


@dataclass(frozen=True)
class Tool:
    name: str
    check: Callable[[], str | None]  # None when present, else why it is absent


def _program(name: str, *fixed: str) -> Callable[[], str | None]:
    """Present on PATH or at one of the fixed paths the tests also look at (sshd: /usr/sbin/sshd, tests/ssh_world.py)."""
    return lambda: None if shutil.which(name) or any(os.path.exists(path) for path in fixed) else f"{name} is not on PATH"


def _module(name: str, package: str) -> Callable[[], str | None]:
    return lambda: None if importlib.util.find_spec(name) else f"the Python module {name} is not importable (pip install {package})"


def _ruff(version: str) -> Callable[[], str | None]:
    def check() -> str | None:
        found = shutil.which("ruff")
        if found is None:
            return f"ruff is not on PATH (pip install ruff=={version})"
        reported = subprocess.run([found, "--version"], capture_output=True, text=True, check=False).stdout.strip()
        if reported != f"ruff {version}":
            return f"{found} reports {reported or 'no version'!r}, the pin is ruff {version}"
        return None
    return check


def _setuptools() -> str | None:
    if importlib.util.find_spec("setuptools") is None or importlib.util.find_spec("wheel") is None:
        return "setuptools and wheel are not both importable"
    import setuptools
    if int(setuptools.__version__.split(".")[0]) < 77:
        return f"setuptools {setuptools.__version__} is older than 77"
    return None


def _opt_in(variable: str, environ: Mapping[str, str], *programs: str) -> Callable[[], str | None]:
    def check() -> str | None:
        if environ.get(variable) != "1":
            return f"opt-in: {variable}=1 is not set"
        absent = [name for name in programs if shutil.which(name) is None]
        return f"{', '.join(absent)} not on PATH" if absent else None
    return check


def required_tools(root: Path = ROOT) -> list[Tool]:
    """Tools whose absence makes tests skip and which a gate host must have."""
    tools = [Tool("ruff", _ruff(pinned_ruff_version(root))), Tool("helm", _program("helm")), Tool("PyYAML", _module("yaml", "PyYAML"))]
    tools += [Tool(name, _program(name)) for name in (
        "node", "git", "openssl", "bwrap", "prlimit", "ssh", "ssh-keygen", "socat", "ss", "qrencode", "pdftotext")]
    tools.append(Tool("sshd", _program("sshd", os.environ.get("FORGECOMMAND_SSHD_PATH", "/usr/sbin/sshd"))))
    return tools


def optional_tools(environ: Mapping[str, str] = os.environ) -> list[Tool]:
    """Skips that stay optional: the gate lists them and does not fail on them."""
    return [
        Tool("kind", _opt_in("FORGECOMMAND_KIND_TESTS", environ, "kind", "docker")),
        Tool("authentik", _opt_in("FORGECOMMAND_AUTHENTIK_TESTS", environ, "docker")),
        Tool("docker", _opt_in("FORGECOMMAND_DOCKER_TESTS", environ, "docker")),
        Tool("sandbox-net", _opt_in("FORGECOMMAND_SANDBOX_NET_TESTS", environ, "bwrap")),
        Tool("setuptools/wheel", _setuptools),
        Tool("OMP", _program("omp")),
        Tool("reflink folder", lambda: None if environ.get("FC_TEST_REFLINK_DIR") else "FC_TEST_REFLINK_DIR is not set: the two worker reflink test modules skip (docs/testing/README.md says how to make one)"),
    ]


def absent(tools: list[Tool]) -> list[tuple[str, str]]:
    return [(tool.name, reason) for tool in tools if (reason := tool.check()) is not None]


def required_report(missing: list[tuple[str, str]]) -> str:
    lines = ["GATE TOOLING FAILED: the suite would skip tests for these missing tools:"]
    lines += [f"  - {name}: {reason}" for name, reason in missing]
    return "\n".join(lines)


def optional_report(skipped: list[tuple[str, str]]) -> str:
    if not skipped:
        return "Optional environment skips: none (every optional proof can run)"
    return "\n".join(["Optional environment skips (not required for the gate):"] + [f"  - {name}: {reason}" for name, reason in skipped])


def main() -> int:
    missing = absent(required_tools())
    print(required_report(missing) if missing else "Gate tooling OK: every required tool is present")
    print(optional_report(absent(optional_tools())))
    return 2 if missing else 0


if __name__ == "__main__":
    raise SystemExit(main())
