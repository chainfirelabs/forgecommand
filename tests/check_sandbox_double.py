"""Deterministic stand-in for the bubblewrap controller-check sandbox.

Hosts that restrict unprivileged user namespaces cannot run bubblewrap, so
end-to-end controller tests inject this argv factory.  It keeps the properties
those tests assert (cleared environment, working directory, interpreter
bytecode redirected away from the worktree) but is NOT a security boundary;
the real sandbox argv is asserted in tests/test_verification_sandbox.py.
"""
from __future__ import annotations

import tempfile
from pathlib import Path


def passthrough_check_argv(command: str, worktree: Path) -> list[str]:
    cache = Path(tempfile.gettempdir()) / "forgecommand-test-check-pycache"
    return [
        "/usr/bin/env", "-C", str(worktree), "-i", "PATH=/usr/bin:/bin", "HOME=/tmp", "LANG=C.UTF-8",
        f"PYTHONPYCACHEPREFIX={cache}", "/usr/bin/bash", "--noprofile", "--norc", "-c", command,
    ]


_SITECUSTOMIZE = """\
import tempfile
from pathlib import Path
import forgecommand.verification as _verification


def _argv(command, worktree):
    cache = Path(tempfile.gettempdir()) / "forgecommand-test-check-pycache"
    return ["/usr/bin/env", "-C", str(worktree), "-i", "PATH=/usr/bin:/bin", "HOME=/tmp", "LANG=C.UTF-8",
            "PYTHONPYCACHEPREFIX=" + str(cache), "/usr/bin/bash", "--noprofile", "--norc", "-c", command]


_verification.check_argv_factory = _argv
"""


def install_in_spawned_processes(case, directory: Path) -> None:
    """Make spawn-started test child processes use the same deterministic double.

    A multiprocessing "spawn" child is a fresh interpreter, so a unittest patch
    does not reach it.  This test-only sitecustomize is put first on its
    PYTHONPATH; production code has no environment-controlled sandbox switch.
    """
    import os
    from unittest.mock import patch

    directory.mkdir(parents=True, exist_ok=True)
    (directory / "sitecustomize.py").write_text(_SITECUSTOMIZE, encoding="utf-8")
    existing = os.environ.get("PYTHONPATH")
    patcher = patch.dict(os.environ, {"PYTHONPATH": str(directory) + (os.pathsep + existing if existing else "")})
    patcher.start()
    case.addCleanup(patcher.stop)
