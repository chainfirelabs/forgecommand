"""The Fleet steps on an Upgrade whose release raises the qualification suite (R16-WIZARD-FLEET-UPGRADE).

The active Fleet was imported from a manifest whose suite version is one lower than this release's and is qualified for it.  When nothing but the release
defaults differ (the suite version and the health limits), the Fleet keeps serving until its qualification expires: the import, qualification and activation
steps pass on it.  When anything else differs, the step names what differs and offers the next free Fleet name inside the step, with its own plan and yes.
Fake runner, neutral names, a loopback address with an OS-chosen port, no network, no live controller.
"""
from __future__ import annotations

import copy
import hashlib
import io
import json
import socket
import tempfile
import unittest
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests.test_setup_wizard_models import outcome

ACTIVE, NEXT, SERVER, PROFILE = "example-fleet", "example-fleet-001", "example-primary", "example-deploy"
SUITE = "example-suite"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


URL = f"http://127.0.0.1:{_free_port()}/v1"


def manifest(fleet_id: str, *, suite_version: str, model: str = "example-model", time_limits: bool = False, swap: int = 0) -> dict[str, object]:
    health: dict[str, object] = {"oom_must_be_false": True, "max_restarts": 0, "max_latency_ms": 120000, "max_swap_delta_bytes": swap}
    if time_limits:
        health["time_limits"] = {"request_seconds": 600}
    return {"fleet_id": fleet_id, "deployment_profile_id": PROFILE, "network": "LOOPBACK", "tls": False, "auth": "LOCAL_ADMIN", "lan_http_acknowledgement_digest": None,
            "activation_policy": {"confirmation_required": True, "allow_lan_http": False, "health_policy": health,
                                  "required_suites": [{"capability_id": "cap-primary", "role": "implementation", "suite_id": SUITE, "suite_version": suite_version}]},
            "endpoints": [{"endpoint_id": SERVER, "capability_id": "cap-primary", "url": URL, "provider": "example", "model": model, "roles": ["implementation"]}]}


def digest_of(payload: dict[str, object]) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


class World(sw.CommandRunner):
    """One controller: the active Fleet imported from the older release's manifest and qualified for it; ``fleet draft`` gives this release's manifest."""

    def __init__(self, *, model: str = "example-model", expires_in: timedelta = timedelta(days=20)) -> None:
        super().__init__(env={"PATH": ""})
        self.argv: list[list[str]] = []
        self.imported: list[str] = []
        self.model = model
        old = manifest(ACTIVE, suite_version="3", swap=1024)
        self.fleets: dict[str, dict[str, object]] = {ACTIVE: old}
        now = datetime.now(UTC)
        self.expires = now + expires_in
        self.records = {ACTIVE: [{"qualification_id": "q-1", "manifest_digest": digest_of(old), "endpoint_id": SERVER, "capability_id": "cap-primary",
                                  "roles": ["implementation"], "result": "PASS", "observed_at": (now - timedelta(days=1)).isoformat(),
                                  "expires_at": self.expires.isoformat(), "availability": "AVAILABLE" if expires_in > timedelta(0) else "EXPIRED"}]}

    def capture(self, args: Sequence[str], **_kwargs):      # type: ignore[no-untyped-def]
        command = list(args)
        self.argv.append(command)
        value = command[command.index("--fleet-id") + 1] if "--fleet-id" in command else None
        if command[:3] == ["setup", "endpoint", "list"]:
            return outcome(0, {"endpoints": [{"endpoint_id": SERVER, "url": URL, "primary": True, "model_roles": ["implementation"]}]})
        if command[:3] == ["setup", "endpoint", "telemetry"]:
            return outcome(4, {"status": "PLAN", "digest": "ef" * 32, "unit": "example-model.service", "system": False, "container": None, "unchanged": True,
                               "sentence": "runs as example-model.service"})
        if command[:2] == ["fleet", "list"]:
            rows = [{"fleet_id": name, "manifest_digest": digest_of(body), "versions": 1, "state": "ACTIVE" if name == ACTIVE else "INACTIVE",
                     **({"active_manifest_digest": digest_of(body)} if name == ACTIVE else {})} for name, body in self.fleets.items()]
            return outcome(0, {"active_fleet_id": ACTIVE, "fleets": rows})
        if command[:2] == ["fleet", "status"]:
            body = self.fleets[str(value)]
            return outcome(0, {"fleet_id": value, "manifest_digest": digest_of(body), "deployment_profile_id": PROFILE, "activation": "ACTIVE" if value == ACTIVE else "INACTIVE",
                               "capabilities": {"cap-primary": {"endpoint_id": SERVER}}})
        if command[:2] == ["fleet", "check-id"]:
            if command[2] == ACTIVE:
                return outcome(0, {"fleet_id": ACTIVE, "available": False, "state": "ACTIVE", "suggested_id": NEXT,
                                   "message": f"Fleet '{ACTIVE}' is active and taken, so a different manifest cannot be imported under it. "
                                              f"Use the next free id '{NEXT}' (or deactivate '{ACTIVE}' first)."})
            return outcome(0, {"fleet_id": command[2], "available": True, "state": "UNUSED", "suggested_id": None, "message": "free"})
        if command[:2] == ["fleet", "draft"]:
            payload = manifest(str(value), suite_version="5", model=self.model, time_limits=True)
            draft = {"object_id": value, "payload": payload, "payload_sha256": digest_of(payload), "schema_version": "1.0"}
            return sw.CommandOutcome(0, json.dumps(draft), "", draft)
        if command[:2] == ["fleet", "import"]:
            body = json.loads(Path(command[command.index("--manifest") + 1]).read_text())
            self.imported.append(body["object_id"])
            self.fleets[body["object_id"]] = body["payload"]
            return outcome(0, {"fleet_id": body["object_id"]})
        if command[:2] == ["qualification", "list"]:
            body = self.fleets[str(value)]
            return outcome(0, {"fleet_id": value, "manifest_digest": digest_of(body), "payload": copy.deepcopy(body), "records": self.records.get(str(value), []),
                               "endpoints": [{"endpoint_id": SERVER, "capability_id": "cap-primary", "roles": ["implementation"], "dispatch_ready_roles": ["implementation"]}]})
        if command[:1] == ["doctor"]:
            return outcome(0, {"checks": [{"check_id": "inference.network_policy", "evidence": {"disabled_endpoint_names": [], "disabled_endpoints": []}}]})
        raise AssertionError(f"unexpected command {command}")


def drive(world: World, replies: list[str], root: Path, *, count: int = 3) -> tuple[int | None, str, list[str]]:
    """The import, qualification and activation steps (steps 16 to 18 of a full run) at a terminal; returns the exit code (None when input ran out), the text and the prompts."""
    asked: list[str] = []
    out = io.StringIO()
    feed = iter(replies)

    def read_line(prompt: str) -> str:
        asked.append(prompt)
        try:
            return next(feed)
        except StopIteration:
            raise EOFError from None
    session = sw.Session(steps=steps_module.fleet_steps()[:count], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=root,
                         runner=world, answers=None, interactive=True, read_line=read_line)
    try:
        code: int | None = sw.run_wizard(session)
    except EOFError:
        code = None
    return code, out.getvalue(), asked


class FleetUpgradeTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def test_only_the_release_defaults_differ_so_the_active_fleet_keeps_serving(self) -> None:
        world = World()
        _code, text, asked = drive(world, [""], self.root)
        self.assertIn(f"Fleet '{ACTIVE}' keeps serving; its qualification is valid until {world.expires.date().isoformat()}. This release qualifies with suite version 5; "
                      "to move to it now, record a new Fleet and qualify it (choose Change); otherwise you are asked again when the qualification expires.", text)
        self.assertNotIn("Not done", text)
        self.assertIn(f"Done: The model server '{SERVER}' is qualified for every role", text)
        self.assertIn(f"Done: Fleet '{ACTIVE}' is active on its newest version", text)
        self.assertEqual([], world.imported)
        self.assertEqual([], [command for command in world.argv if command[:2] in (["qualification", "run"], ["fleet", "plan-activate"])])
        self.assertFalse(any("name for the new Fleet" in prompt for prompt in asked), asked)

    def test_release_defaults_with_an_expired_qualification_name_the_suite_and_offer_a_free_name(self) -> None:
        world = World(expires_in=timedelta(days=-1))
        _code, text, asked = drive(world, ["", "no"], self.root, count=1)
        self.assertIn(f"Not done: The newest imported version of Fleet '{ACTIVE}' differs from the Fleet the current configuration of '{SERVER}' gives "
                      "(this release's qualification suite and health limits).", text)
        self.assertTrue(any("A name for the new Fleet" in prompt for prompt in asked), asked)

    def test_a_changed_model_is_named_and_the_next_free_name_is_offered_in_the_step(self) -> None:
        world = World(model="example-model-2")
        _code, text, asked = drive(world, ["", "yes"], self.root, count=1)
        self.assertIn(f"Not done: The newest imported version of Fleet '{ACTIVE}' differs from the Fleet the current configuration of '{SERVER}' gives "
                      "(the model, this release's qualification suite and health limits).", text)
        self.assertIn(f"The new Fleet will be recorded as '{NEXT}'.", text)
        self.assertEqual([NEXT], world.imported, text)
        self.assertNotIn("Change the answer to use another name", text)
        self.assertNotIn("is active and taken", text)
        self.assertIn(f"Done: Fleet '{NEXT}' is imported", text)

    def test_change_the_answer_after_a_failure_asks_for_the_fleet_name(self) -> None:
        world = World(model="example-model-2")
        _code, text, asked = drive(world, ["", "no", "c", "example-fleet-007", PROFILE, "yes"], self.root, count=1)
        self.assertIn("Failed: You did not say yes, so nothing was imported.", text)
        self.assertTrue(any("A short name for the new Fleet" in prompt for prompt in asked), asked)
        self.assertEqual(["example-fleet-007"], world.imported, text)
        self.assertNotIn("Change the answer to use another name", text)


if __name__ == "__main__":
    unittest.main()
