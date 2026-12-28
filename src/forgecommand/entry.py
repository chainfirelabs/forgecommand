"""The console-script entry points: ``forgecommand`` and ``forgecommand-worker``.

The shell launchers in ``bin/`` run each command as ``python -B -P -m <module>``.  A console script cannot pass ``-B``, so these two functions set the equivalent flag
(``sys.dont_write_bytecode``) *before* the command's own modules are imported, and only then import and run the same ``main`` with the same arguments and exit status.
That keeps an installed release from gaining bytecode files it did not have at install time.  The only modules compiled before the flag is set are this one and the
package's ``__init__``, and an installation has both compiled already (pip does it).  See docs/development/releases.md for everything that differs from the launchers.
"""
from __future__ import annotations

import os
import sys
from collections.abc import Callable


def _run(main: Callable[[], int]) -> int:
    """Run ``main``; a closed stdout pipe (``forgecommand task list --json | head -1``) ends quietly with exit 0.

    The output is flushed here so a write that fails fails inside the ``try``.  After a broken pipe stdout is pointed at the null device, so the interpreter's own flush at exit has nothing left to complain about."""
    try:
        status = main()
        sys.stdout.flush()
        return status
    except BrokenPipeError:
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (OSError, ValueError):
            pass
        return 0


def cli() -> int:
    sys.dont_write_bytecode = True
    from .cli import main
    return _run(main)


def worker() -> int:
    sys.dont_write_bytecode = True
    from .worker.main import main
    return _run(main)


if __name__ == "__main__":
    raise SystemExit(cli())
