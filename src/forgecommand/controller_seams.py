"""Late-bound seams between the controller mixins and ``forgecommand.controller`` (FR-43).

The behavior of ``Controller`` is implemented by mixin modules, but a handful of module-level collaborators have always
been replaceable at ``forgecommand.controller.<name>`` (the deterministic tests substitute the network probe, the
process-identity readers, the check runner, the runner-configuration writer and the HTTP client there).  Code that
moved out of ``controller.py`` keeps calling the same bare names; here each name is a thin forwarder that looks the real
collaborator up on the ``forgecommand.controller`` module at call time, so a replacement made there is still honored
and the production behavior is the original function, unchanged.
"""
from __future__ import annotations

import sys
from typing import Any


def _owner() -> Any:
    return sys.modules["forgecommand.controller"]


def endpoint_healthy(*args: Any, **kwargs: Any) -> Any:
    return _owner().endpoint_healthy(*args, **kwargs)


def netbird_available(*args: Any, **kwargs: Any) -> Any:
    return _owner().netbird_available(*args, **kwargs)


def process_absent(*args: Any, **kwargs: Any) -> Any:
    return _owner().process_absent(*args, **kwargs)


def process_identity(*args: Any, **kwargs: Any) -> Any:
    return _owner().process_identity(*args, **kwargs)


def process_matches(*args: Any, **kwargs: Any) -> Any:
    return _owner().process_matches(*args, **kwargs)


def run_checks(*args: Any, **kwargs: Any) -> Any:
    return _owner().run_checks(*args, **kwargs)


def write_omp_acp_configuration(*args: Any, **kwargs: Any) -> Any:
    return _owner().write_omp_acp_configuration(*args, **kwargs)


def HTTPConnection(*args: Any, **kwargs: Any) -> Any:  # noqa: N802 - mirrors the class it forwards to
    return _owner().HTTPConnection(*args, **kwargs)
