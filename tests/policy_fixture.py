"""Fixture helper for suites that exercise a MECHANISM on the shipped repository (capacity, parallel dispatch, the publication ledger).

The shipped ``orchestrator_core`` profile is now enforced as written (FR-05): one claim per repository, no controller publication.
Those mechanism tests need several claims or a publication approval, so their copy of ``config/policies.json`` has exactly those
two gates opened.  The gates themselves are proven against the unmodified shipped file in ``tests/test_policy_enforcement.py``.
"""
from __future__ import annotations

import json
from pathlib import Path

REPOSITORY_PROFILE = "orchestrator_core"


def relax_shipped_policy_gates(config_dir: Path, *, parallelism: bool = True, publication: bool = True) -> None:
    path = Path(config_dir) / "policies.json"
    body = json.loads(path.read_text(encoding="utf-8"))
    profile = body["profiles"][REPOSITORY_PROFILE]
    if parallelism:
        profile["restricted_parallelism"] = False
    if publication:
        profile["controller_can_push"] = True
    path.write_text(json.dumps(body), encoding="utf-8")
