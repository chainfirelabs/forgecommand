"""Test-suite isolation (FR-16).

ACP runner directories now live under ``$XDG_RUNTIME_DIR/forgecommand``.  A test run that dispatched workers into the
developer's real runtime directory would fill it (it is memory-backed on most systems) and leave directories behind, so
importing this package points ``XDG_RUNTIME_DIR`` at a private temporary directory that is removed when the interpreter
exits.  The directory name is kept short on purpose: every socket path under it must fit an ``AF_UNIX`` address.

Importing it also gives the process a private home for ForgeCommand's state, configuration and data, and installs the guard on wizard
sessions (``tests/private_home.py``), so no test reads or writes the folders of the person who runs the suite.
"""
from __future__ import annotations

import atexit
import os
import shutil
import tempfile
from pathlib import Path


def _short_base() -> str | None:
    """A short directory for the suite's private runtime and fallback bases (F-084).

    Every runner socket path must fit an ``AF_UNIX`` address (107 bytes).  Under a long ``TMPDIR`` the private runtime directory
    did not fit, so a dispatching test fell back to the machine's real ``/tmp/forgecommand-acp-*`` layout and left runner
    directories there for every controller of the same user to see.  A short base keeps the paths valid and the scratch private.
    """
    for candidate in ("/tmp", "/var/tmp"):
        if os.path.isdir(candidate) and os.access(candidate, os.W_OK | os.X_OK):
            return candidate
    return None


# Git's repository-locating variables (git exports GIT_DIR when it runs a hook from a worktree) make every ``git init`` or
# ``git -C <tmp> config`` in a test act on that repository instead of the temporary one: it is reinitialised (core.bare=true)
# and receives the tests' user.name/user.email.  Remove them so a test's git command only ever touches the directory it names.
# GIT_CONFIG_GLOBAL is left alone on purpose: tests may rely on a global identity.
_GIT_REDIRECTS = (
    "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_PREFIX", "GIT_CONFIG", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT",
)
for _name in list(os.environ):
    if _name in _GIT_REDIRECTS or _name.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")):
        del os.environ[_name]

# The parallel runner (scripts/run_tests_parallel.py) gives every worker slot its own private ``<slot>/xdg-runtime`` and says so with
# FC_TEST_SLOT_RUNTIME=1; its PRELOAD imports this package, which must keep that directory rather than replace it (PX-R8 B4).  The
# slot directory is kept only if it is usable as is: an existing, owner-only directory no longer than the one this package would make
# itself (``<short base>/x<8 characters>``, PX-R8 B5), so every socket path under it fits as it always did.
_SLOT = os.environ.get("XDG_RUNTIME_DIR", "") if os.environ.get("FC_TEST_SLOT_RUNTIME") == "1" else ""
_OWN_LENGTH = len(os.path.join(_short_base() or tempfile.gettempdir(), "x" + "0" * 8))
_KEEP_SLOT = bool(_SLOT) and os.path.isdir(_SLOT) and len(_SLOT) <= _OWN_LENGTH and (os.stat(_SLOT).st_mode & 0o077) == 0
if _KEEP_SLOT:
    _RUNTIME = _SLOT
else:
    _RUNTIME = tempfile.mkdtemp(prefix="x", dir=_short_base())
    os.chmod(_RUNTIME, 0o700)
    os.environ["XDG_RUNTIME_DIR"] = _RUNTIME
# HOME and the folder variables lead only into temporary folders from here on, in this process and in every child that is handed its environment.
from . import private_home as _private_home  # noqa: E402

_private_home.use_private_home(os.environ, _short_base())

# Tests parse CLI stdout as JSON; plain-English mode (D-017) is exercised explicitly in tests/test_plain_output.py.
os.environ.setdefault("FORGECOMMAND_OUTPUT", "json")

# Row 133: the CLI's output state is one process-wide object (``cli.output_state()``).  ``cli.main`` leaves it in whatever mode the last command asked for,
# so every test is run between a snapshot and a restore of that state, and no module leaks it to the next one (tests/test_cli_output_reset.py).
import sys as _sys  # noqa: E402
import unittest as _unittest  # noqa: E402

_run_one_test = _unittest.TestCase.run


def _run_with_output_state_kept(self, result=None):  # noqa: ANN001, ANN202
    cli = _sys.modules.get("forgecommand.cli")
    state = getattr(cli, "_OUTPUT", None)
    saved = (state, dict(vars(state)), list(state.records)) if state is not None else None
    try:
        return _run_one_test(self, result)
    finally:
        if saved is not None:
            saved[0].__dict__.clear()
            saved[0].__dict__.update(saved[1])
            saved[0].records = saved[2]


_unittest.TestCase.run = _run_with_output_state_kept
if not _KEEP_SLOT:
    atexit.register(shutil.rmtree, _RUNTIME, True)  # (the runner removes a slot's own directory)

# The deterministic suite never runs the installed OMP, not even to prepare its natives cache (F-044): preparation then simply
# produces nothing and runners fall back to a private on-disk copy.  Tests of the cache itself pass their own runner.
from forgecommand.runtime import omp_natives as _omp_natives  # noqa: E402

_omp_natives._default_runner = lambda command, timeout: None

# The cross-namespace runner sweep also looks at the per-user /tmp fallback layouts; point it at a scratch directory so the suite
# never inspects (or removes anything from) the machine's real /tmp.
from forgecommand import runner_dirs as _runner_dirs  # noqa: E402

_TMP_BASE = Path(tempfile.mkdtemp(prefix="t", dir=_short_base()))
_runner_dirs.TMP_BASE = _TMP_BASE
atexit.register(shutil.rmtree, _TMP_BASE, True)

# PX-R8 C0 (ECO-D-146): the worker asks the service manager whether the systemd unit that owns its cgroup is delegated, a scope included.  The suite itself runs in a scope that
# ``systemd-run --scope`` (or the terminal) made without Delegate=yes, so fixtures that build a real WorkerRunner or JobGroups in the suite's own process would all fall back.  The
# manager's answer for THAT scope only (the suite's own cgroup, read once here) is "yes"; every other unit is asked for real, and the fail-closed path is tested with an explicit
# answer and with the real manager (tests/test_px11_r8c_worker.py).
from forgecommand.worker import job_group as _job_group  # noqa: E402

_SUITE_SCOPE = (_job_group.own_cgroup() or Path("/")).name
real_manager_answer = _job_group.manager_answer


def _suite_scope_delegated(argv: list[str]) -> tuple[int, str]:
    if _SUITE_SCOPE.endswith(".scope") and argv[-3:] == [_SUITE_SCOPE, "--property=Delegate", "--value"]:
        return 0, "yes\n"
    return real_manager_answer(argv)


_job_group.manager_answer = _suite_scope_delegated

# A wizard session that would read the dashboard address through folders outside a temporary one fails its test.
_private_home.guard_wizard_sessions()
