"""The suite's private home for ForgeCommand state, configuration and data, and the guard that keeps wizard sessions out of anyone's own folders.

The product finds its folders from ``HOME``, ``XDG_STATE_HOME``, ``XDG_CONFIG_HOME``, ``XDG_DATA_HOME`` and ``FORGECOMMAND_ROOT``, and an
environment that names no ``HOME`` falls back to the home folder of the process.  Importing the tests package therefore gives the process
a private temporary home and drops any of the other four that points outside a temporary folder.  A value that is already temporary is
kept, so a test, and every child process it starts, keeps the folders it chose.  The guard then fails a wizard session whose environment
would still resolve a folder outside a temporary one when it says where the dashboard is.
"""
from __future__ import annotations

import atexit
import os
import pwd
import shutil
import site
import tempfile
from collections.abc import Mapping, MutableMapping
from pathlib import Path

FOLDER_VARIABLES = ("XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "FORGECOMMAND_ROOT")
# Set only on the command line of a helper that a harness runs inside a sandbox of its own (``tests/test_guide_commands.py``): the folders
# it was given there are the sandbox's, wherever they lie, and nothing in it is anyone's own.
KEEP_VARIABLE = "FC_TEST_SANDBOX_FOLDERS"
# Taken once, at import: a test that moves TMPDIR later does not widen what counts as temporary.
_TEMPORARY = tuple(dict.fromkeys(form for folder in (tempfile.gettempdir(), "/tmp", "/var/tmp")
                                 for form in (os.path.abspath(folder), os.path.realpath(folder))))


class StateOutsideTemporaryFolder(AssertionError):
    """A wizard session in a test would look for ForgeCommand's folders outside every temporary folder."""


def user_home() -> str:
    """The home folder of the user running the suite, from the user database.  Only for what a test really means by it: a tool installed
    there, or a file there that a test proves it neither shows nor changes.  Never for ForgeCommand's own folders."""
    return pwd.getpwuid(os.getuid()).pw_dir


def is_temporary(path: str) -> bool:
    """Whether ``path`` lies inside a temporary folder.  Judged by its name alone: nothing at the path is looked at."""
    if not os.path.isabs(path):
        return False
    normal = os.path.normpath(path)
    return any(normal.startswith(root.rstrip(os.sep) + os.sep) for root in _TEMPORARY)


def _quoted(path: str) -> str:
    return '"' + path.replace("\\", "\\\\").replace('"', '\\"') + '"'


def keep_git_identity(environ: Mapping[str, str], user_home: str, private: str) -> None:
    """Git reads its global settings from the home folder, so the private one includes the files it would have read, in git's order."""
    configured = environ.get("XDG_CONFIG_HOME") or os.path.join(user_home, ".config")
    originals = (os.path.join(configured, "git", "config"), os.path.join(user_home, ".gitconfig"))
    text = "".join(f"[include]\n\tpath = {_quoted(path)}\n" for path in originals if os.path.isabs(path))
    Path(private, ".gitconfig").write_text(text, encoding="utf-8")


def use_private_home(environ: MutableMapping[str, str], base: str | None) -> str | None:
    """Make sure no folder variable in ``environ`` leads outside a temporary folder.  Returns the private home, when this call made one."""
    if environ.get(KEEP_VARIABLE) == "1":
        return None
    private = None
    given = environ.get("HOME", "")
    if not is_temporary(given):
        user_home = given or pwd.getpwuid(os.getuid()).pw_dir
        private = tempfile.mkdtemp(prefix="h", dir=base)
        atexit.register(shutil.rmtree, private, True)
        keep_git_identity(environ, user_home, private)
        # A child interpreter finds the packages installed for the person through HOME, so it is told where they are.
        if os.path.isdir(site.getusersitepackages()):
            environ.setdefault("PYTHONUSERBASE", site.getuserbase())
        environ["HOME"] = private
    for name in FOLDER_VARIABLES:
        if name in environ and not is_temporary(environ[name]):
            del environ[name]
    return private


def folders_outside_temporary(env: Mapping[str, str]) -> list[str]:
    """The folders and files setup would use under ``env`` that are not inside a temporary folder.  Worked out by name only."""
    from forgecommand.setup_reset import setup_roots

    try:
        roots = setup_roots(env)
    except Exception:        # noqa: BLE001 - an environment setup refuses leads nowhere, so nothing is read through it
        return []
    return sorted(f"{name}: {path}" for name, path in roots.items() if not is_temporary(str(path)))


def guard_wizard_sessions() -> None:
    """Fail a wizard session that is about to read the dashboard address from folders outside a temporary one."""
    from forgecommand import setup_wizard

    original = setup_wizard.Session.dashboard_sentence

    def dashboard_sentence(session: setup_wizard.Session) -> str:
        if not session.next_dashboard:      # a sentence that was given is printed as it is: nothing is resolved
            outside = folders_outside_temporary(session.runner.environment)
            if outside:
                raise StateOutsideTemporaryFolder(
                    "this wizard session resolves folders outside every temporary folder; give its runner a temporary HOME. " + "; ".join(outside))
        return original(session)

    setup_wizard.Session.dashboard_sentence = dashboard_sentence
