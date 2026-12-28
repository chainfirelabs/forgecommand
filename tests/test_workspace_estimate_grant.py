"""FC-PX-11 S2b (ECO-D-121(b)): the job grant carries the Admin setting workspace_estimate_default_bytes, additively, and still fits the protocol schema.

No network, no live controller: a worker service over a stub database and stub settings.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from types import SimpleNamespace

from jsonschema import Draft202012Validator

from forgecommand.worker_protocol import ProtocolError, validate
from forgecommand.worker_service import WorkerService

JOB = {"job_id": "job-1", "kind": "STEP", "dispatch_id": "d-1", "runner_id": "r-1", "attempt_id": "a-1", "lease_id": "l-1", "packet_sha256": "0" * 64, "base_sha": "1" * 40, "endpoint_name": "local-model"}
INPUT = {"name": "packet", "sha256": "2" * 64, "bytes": 10}


OLD_SCHEMA = Path(__file__).parent / "fixtures" / "worker-protocol-v1.b93cadc0.schema.json"     # the previous release's strict worker schema (git show b93cadc0:src/forgecommand/schemas/...)
MACHINE = {"machine_id": "m-1"}
CACHE_FIELDS = {"bundle_prerequisites": [], "input_generation": 1, "accept_seconds": 600}


def cache(ready: bool) -> SimpleNamespace:
    return SimpleNamespace(offers=lambda _m: ready, grant_ready=lambda _m: ready, grant_fields=lambda _job: dict(CACHE_FIELDS))


def service(settings: object, ready: bool | None = True) -> WorkerService:
    made = WorkerService.__new__(WorkerService)
    made.db = SimpleNamespace(query=lambda *_a, **_k: [INPUT])
    made.project_cache = None if ready is None else cache(ready)
    made.settings = settings
    return made


class GrantCarriesTheEstimate(unittest.TestCase):
    def test_the_grant_carries_the_default_and_a_changed_value_and_validates(self) -> None:
        for value in (2147483648, 4294967296):
            grant = service(SimpleNamespace(workspace_estimate_default_bytes=value)).grant(JOB, MACHINE)
            self.assertEqual(value, grant["workspace_estimate_default_bytes"])               # mutant: the field is not carried
            validate("grant", grant)

    def test_without_the_setting_the_grant_is_as_before(self) -> None:
        for settings in (None, SimpleNamespace()):
            grant = service(settings).grant(JOB, MACHINE)
            self.assertNotIn("workspace_estimate_default_bytes", grant)
            validate("grant", grant)

    def test_the_schema_refuses_zero_and_accepts_a_grant_without_the_field(self) -> None:
        grant = service(SimpleNamespace(workspace_estimate_default_bytes=1)).grant(JOB, MACHINE)
        validate("grant", grant)
        with self.assertRaises(ProtocolError):
            validate("grant", {**grant, "workspace_estimate_default_bytes": 0})


class OlderWorkersNeverSeeTheField(unittest.TestCase):
    """R-S8: the previous release's worker validates a grant with additionalProperties false; a session not ready for the cache fields must get a grant it accepts."""

    def old_validator(self) -> Draft202012Validator:
        schema = json.loads(OLD_SCHEMA.read_text(encoding="utf-8"))
        return Draft202012Validator({"$ref": "#/$defs/grant", "$defs": schema["$defs"]})

    def test_a_session_not_ready_for_the_cache_gets_no_field_and_the_old_schema_accepts_the_grant(self) -> None:
        settings = SimpleNamespace(workspace_estimate_default_bytes=4294967296)
        for ready in (False, None):                                                          # not ready, and no cache at all
            grant = service(settings, ready).grant(JOB, MACHINE)
            self.assertNotIn("workspace_estimate_default_bytes", grant)                      # mutant: the field goes to every session
            self.old_validator().validate(grant)

    def test_the_old_schema_does_refuse_the_field_and_a_ready_session_still_gets_it(self) -> None:
        settings = SimpleNamespace(workspace_estimate_default_bytes=4294967296)
        ready = service(settings, True).grant(JOB, MACHINE)
        self.assertEqual(4294967296, ready["workspace_estimate_default_bytes"])
        self.assertEqual(1, ready["input_generation"])
        self.assertFalse(self.old_validator().is_valid(ready))                               # the fixture really is strict (else the test above proves nothing)


if __name__ == "__main__":
    unittest.main()
