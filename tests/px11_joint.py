"""FC-PX-11 S4: where the joint tests find the worker half, and what happens when they cannot.

The worker tree is ``FC_PX11_WORKER_TREE`` when set, else this checkout (after the controller and worker branches are merged both halves live in one tree, so the merged commit is
both trees).  A joint class whose tree is not reachable is skipped, named, as before; under ``FC_PX11_REQUIRE_JOINT=1`` (set by the gate) it is a failure instead, so a joint run
can never pass the gate by skipping.
"""
from __future__ import annotations

import os
import unittest
from collections.abc import Callable
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
REQUIRE = "FC_PX11_REQUIRE_JOINT"
TREE = "FC_PX11_WORKER_TREE"


def worker_tree() -> Path:
    """The tree the joint child imports ``forgecommand`` from: ``FC_PX11_WORKER_TREE``, else this checkout."""
    named = os.environ.get(TREE)
    return Path(named) if named else REPO_ROOT


def required() -> bool:
    return os.environ.get(REQUIRE) == "1"


def joint(reachable: bool, reason: str) -> Callable[[type], type]:
    """A class decorator for a joint test class: unchanged when the worker half is reachable; otherwise skipped with ``reason``, or, under ``FC_PX11_REQUIRE_JOINT=1``, failed with it."""
    if reachable:
        return lambda cls: cls
    if not required():
        return unittest.skip(reason)

    def fail(cls: type) -> type:
        def setUpClass(klass: type) -> None:
            raise AssertionError(f"{REQUIRE}=1 and the joint run cannot start: {reason}")
        cls.setUpClass = classmethod(setUpClass)
        return cls
    return fail
