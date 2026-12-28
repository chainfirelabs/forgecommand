"""TEST-ONLY fixture for the guide harness: leaves a sandbox controller's root with a Fleet that has one qualified agent tool and one earlier activation, so `agent-tool status` and `agent-tool rollback --plan`
print what a person sees after two activations.

No product command activates a Fleet without a model, so this does what ``tests.test_fc48f2_agent_tool_rollback`` does, in process and before the controller starts: it stores two example agent programs in the
root's own store, appends one qualification record for each (bound to the running build), and activates the first, then the second.  The configured program (the harness's stub) differs from both, so it is the
candidate.  Nothing here changes product code.

Run by the harness's prestart (``python3 -B -m tests.guide_agent_tool`` with ``PYTHONPATH=<checkout>/src:<checkout>`` and ``FORGECOMMAND_ROOT`` set).
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from tests import fast_fixtures


def build() -> None:
    from forgecommand.build_identity import controller_build
    from forgecommand.controller import Controller
    from forgecommand.runtime.agent_tool_store import AgentToolStore
    real_directory = tempfile.TemporaryDirectory

    def directory_here(*args: object, **options: object) -> object:
        # the test modules probe the sandbox at import time in /tmp, which the guide sandbox does not have; the probe only needs some writable folder
        return real_directory(*args, **{**options, "dir": None if options.get("dir") == "/tmp" else options.get("dir")})

    with patch("tempfile.TemporaryDirectory", directory_here):
        from tests.test_fc48c_dispatch_agent_tool import PROGRAM_V1, PROGRAM_V2, VERSION_1, VERSION_2, tool_of
        from tests.test_fc48f2_agent_tool_rollback import RollbackWorld
        from tests.test_qualified_dispatch import ENDPOINT, PRIMARY

    root = Path(os.environ["FORGECOMMAND_ROOT"])
    path = root / "config" / "controller.json"      # the Fleet's endpoint is the shipped primary one, with the identity and catalog digest the records carry
    body = json.loads(path.read_text(encoding="utf-8"))
    for key, value in json.loads((fast_fixtures.EXAMPLE_CONFIG / "controller.json").read_text(encoding="utf-8")).items():
        if key.startswith("inference") and key not in body:      # the shipped configuration names no endpoint; the examples folder names the one the Fleet's records use
            body[key] = value
    identity = PRIMARY["provider"] + "/" + PRIMARY["model"]
    body["inference_primary_model_identity"] = identity
    for endpoint in body["inference_endpoints"]["endpoints"]:
        if endpoint["endpoint_id"] == ENDPOINT:
            endpoint["model_identity"] = identity
            endpoint["catalog_digest"] = PRIMARY["catalog_digest"]
    body["qualification_service_units"] = {ENDPOINT: {"unit": "model-server.service"}}      # where the endpoint's restart telemetry comes from, as the setup wizard's qualification step records it
    path.write_text(json.dumps(body), encoding="utf-8")
    build_id = controller_build()      # the build the running controller will compute, taken before the test build is fixed below
    controller = Controller.from_root(root)
    built = RollbackWorld()
    built.controller, built.root = controller, root
    from datetime import UTC, datetime
    built.now = datetime.now(UTC)
    built.source_dir = Path(tempfile.mkdtemp(prefix="guide-agent-tool-", dir=root.parent))
    built.store = AgentToolStore(controller.settings.root)
    with patch("forgecommand.controller.endpoint_healthy", return_value=True):
        built.store_tool(PROGRAM_V1, VERSION_1)
        built.store_tool(PROGRAM_V2, VERSION_2)
        original = built.record
        built.record = lambda digest, **options: original(digest, **{"build": build_id, **options})
        built.two_activations({"agent_tool": tool_of(VERSION_1, PROGRAM_V1)})
    print("Fleet: fleet-one")


if __name__ == "__main__":
    build()
    sys.exit(0)
