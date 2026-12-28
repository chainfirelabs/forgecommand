"""FC-49r4c r4c5 (R12): the Admin intent ``admin.endpoints.telemetry`` changes a model server's telemetry source with the setup command's plan and apply, bound to a digest.

The service lookup is a seam (``setup_endpoint.detect_service``); nothing touches a real unit, container or network.  Each test names the mutant it fails under.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import setup_endpoint
from forgecommand.config import Settings
from forgecommand.worker.service_lookup import LookupRefused, ServiceFound
from tests import fast_fixtures
from tests import test_setup_endpoint as endpoints
from tests.admin_world import AdminWorld

ENDPOINT = "local-model"
UNIT = "model-server.service"
BOX = "box-a"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class _Controller:
    def __init__(self, root: Path) -> None:
        self.root = root

    @property
    def settings(self) -> Settings:
        return Settings.from_root(self.root)


class TelemetryFromTheAdminPage(AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        self.helper = endpoints.World("run")
        self.helper.setUp()
        self.addCleanup(self.helper.doCleanups)
        status, result = self.helper.plan_then_confirm(ENDPOINT, "http://127.0.0.1:8000/v1")
        self.assertEqual(0, status, result)
        self.config = self.helper.config
        self.root = self.helper.root
        self.controller = _Controller(self.root)
        self.service.admin.machine_controller = lambda: self.controller
        self.answer: ServiceFound | Exception = ServiceFound(unit=UNIT, scope="user", pid=7, executable="/usr/bin/example", container=BOX)
        self.asked: list[tuple[str, int]] = []
        patcher = patch.object(setup_endpoint, "detect_service", self.lookup)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.assertEqual(200, self.start_session()[0])
        self.service.admin.machines_overview = lambda principal=None: {}          # (the machines section needs a running controller; this module reads only the telemetry section)

    def lookup(self, address: str, port: int) -> ServiceFound:
        self.asked.append((address, port))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer

    def units(self) -> dict:
        return json.loads(self.config.read_text()).get("qualification_service_units", {})

    def records(self) -> list[dict]:
        return [json.loads(path.read_text()) for path in sorted((Path(self.controller.settings.runtime_dir) / setup_endpoint.RECORD_TELEMETRY).glob("*/record.json"))]

    def confirm(self, device: str, params: dict, digest: str, key: str = "telemetry-1", target: str = ENDPOINT) -> tuple[int, dict]:
        envelope = self.service.new_envelope("admin.endpoints.telemetry", target, params, idempotency_key=key, precondition_digest=digest)
        status, _headers, body = self.post(envelope, self.people[device])
        return status, body

    def preview_of(self, params: dict, device: str = "alex-phone") -> dict:
        status, shown = self.preview(device, "admin.endpoints.telemetry", ENDPOINT, params)
        self.assertEqual(200, status, shown)
        return shown

    # ------------------------------------------------------------------------------------------ the local form
    def test_a_local_preview_and_confirm_write_the_entry_and_the_record(self) -> None:
        before = self.config.read_bytes()
        shown = self.preview_of({"form": "local", "reason": "scratch"})
        preview = shown["preview"]
        self.assertIsNone(preview["blocked"])
        self.assertEqual("The model server runs in the container box-a, which the user service model-server.service runs in the foreground.", preview["changes"][0])   # mutant: R11's sentence is not reused -> differs
        self.assertIn("not recorded →", preview["changes"][1])
        self.assertNotIn("edit", " ".join(preview["changes"]).lower())
        self.assertEqual(before, self.config.read_bytes())                    # a preview changes nothing
        self.assertEqual([("127.0.0.1", 8000)], self.asked[:1])
        status, body = self.confirm("alex-phone", {"form": "local", "reason": "scratch", "plan_digest": preview["plan_digest"]}, shown["precondition_digest"])
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)       # mutant: execute does not apply -> the entry is missing
        self.assertEqual({"unit": UNIT, "system": False, "container": BOX}, self.units()[ENDPOINT])
        (record,) = self.records()
        self.assertEqual(("setup endpoint telemetry", "scratch"), (record["action"], record["inputs"]["reason"]))
        self.assertTrue(record["actor"])                                                      # mutant: actor left empty
        self.assertEqual(before, Path(record["backup"]).read_bytes())                         # the backup is the file as it was
        result = body["result"]
        self.assertIn("from their next run", result["words"])
        self.assertIn("No access was granted and nothing was contacted", result["words"])
        self.assertNotIn("telemetry-grant", result["words"])                                  # the local form names no grant step

    def test_lookup_refusal_is_shown_in_its_own_words_and_nothing_is_written(self) -> None:
        self.answer = LookupRefused("Two services listen on that port, so setup will not guess which one runs the model server.")
        before = self.config.read_bytes()
        shown = self.preview_of({"form": "local"})
        self.assertIn("Two services listen on that port", shown["preview"]["blocked"])        # mutant: the refusal is swallowed or reworded
        self.assertEqual(before, self.config.read_bytes())
        status, body = self.confirm("alex-phone", {"form": "local"}, shown["precondition_digest"])
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertIn("Two services listen", json.dumps(body))
        self.assertEqual(before, self.config.read_bytes())
        self.assertEqual([], self.records())

    def test_an_endpoint_that_is_not_on_this_machine_is_refused_for_the_local_form(self) -> None:
        self.helper.lan("lan-model")
        status, shown = self.preview("alex-phone", "admin.endpoints.telemetry", "lan-model", {"form": "local"})
        self.assertEqual(200, status, shown)
        self.assertIn("not at an address on this machine", shown["preview"]["blocked"])        # mutant: the loopback rule is not applied
        self.assertEqual([], self.asked)

    def test_a_confirm_is_refused_when_the_service_found_now_is_not_the_one_in_the_preview(self) -> None:
        shown = self.preview_of({"form": "local"})
        self.answer = ServiceFound(unit="other.service", scope="user", pid=8, executable="/usr/bin/example", container=None)
        status, body = self.confirm("alex-phone", {"form": "local", "plan_digest": shown["preview"]["plan_digest"]}, shown["precondition_digest"])
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)          # mutant: plan_digest is not compared -> the other service is recorded
        self.assertIn("not what the preview showed", json.dumps(body))
        self.assertEqual({}, self.units())

    def test_a_local_confirm_without_plan_digest_is_refused_and_controller_json_is_unchanged(self) -> None:
        shown = self.preview_of({"form": "local"})
        before = self.config.read_bytes()
        status, body = self.confirm("alex-phone", {"form": "local"}, shown["precondition_digest"])
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)          # mutant: the local confirm runs without the digest that binds the service
        self.assertIn("params.plan_digest is required for the local form", json.dumps(body))
        self.assertEqual(before, self.config.read_bytes())
        self.assertEqual([], self.records())

    # ------------------------------------------------------------------------------------------ the machine form
    def test_the_machine_form_writes_the_entry_names_the_grant_step_and_looks_nothing_up(self) -> None:
        params = {"form": "machine", "machine": "example-machine", "service": "model-a"}
        shown = self.preview_of(params)
        self.assertIn("service model-a on the enrolled machine example-machine", " ".join(shown["preview"]["changes"]))
        self.assertEqual([], self.asked)                                                       # mutant: the machine form runs the local lookup
        status, body = self.confirm("alex-phone", {**params, "plan_digest": shown["preview"]["plan_digest"]}, shown["precondition_digest"])
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual({"machine": "example-machine", "service": "model-a"}, self.units()[ENDPOINT])
        self.assertIn("forgecommand machine telemetry-grant --machine-id example-machine --endpoint local-model", body["result"]["words"])   # mutant: no grant step named
        self.assertEqual([], self.asked)

    def test_an_unchanged_source_is_blocked_and_confirm_writes_nothing(self) -> None:
        params = {"form": "machine", "machine": "example-machine", "service": "model-a"}
        shown = self.preview_of(params)
        status, body = self.confirm("alex-phone", params, shown["precondition_digest"], key="telemetry-first")
        self.assertEqual("SUCCEEDED", body.get("outcome"), body)
        again = self.preview_of(params)
        self.assertIn("Already recorded; nothing to change.", again["preview"]["changes"])     # mutant: an unchanged entry is offered again
        self.assertIsNotNone(again["preview"]["blocked"])
        after = self.config.read_bytes()
        status, body = self.confirm("alex-phone", params, again["precondition_digest"], key="telemetry-second")
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual(after, self.config.read_bytes())
        self.assertEqual(1, len(self.records()))

    def test_a_stale_digest_is_refused_after_controller_json_changes(self) -> None:
        params = {"form": "machine", "machine": "example-machine", "service": "model-a"}
        shown = self.preview_of(params)
        body = json.loads(self.config.read_text())
        body["qualification_service_units"] = {ENDPOINT: {"machine": "other-machine", "service": "model-b"}}
        self.config.write_text(json.dumps(body, indent=2) + "\n")
        edited = self.config.read_bytes()
        status, answer = self.confirm("alex-phone", params, shown["precondition_digest"])
        self.assertEqual(412, status, answer)                                                  # mutant: facts do not include the file's digest and the entry -> applied over the edit
        self.assertEqual(edited, self.config.read_bytes())
        self.assertEqual([], self.records())

    def test_a_file_saved_between_the_plan_and_the_apply_is_refused_and_left_alone(self) -> None:
        params = {"form": "machine", "machine": "example-machine", "service": "model-a"}
        shown = self.preview_of(params)
        real = setup_endpoint.apply
        saved: list[bytes] = []

        def save_then_apply(*args, **kwargs):
            saved.append(self.config.read_bytes() + b"\n")
            self.config.write_bytes(saved[0])
            return real(*args, **kwargs)
        with patch.object(setup_endpoint, "apply", save_then_apply):
            status, body = self.confirm("alex-phone", params, shown["precondition_digest"])
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual(saved[0], self.config.read_bytes())                                   # untouched, not put back to an older copy
        self.assertIn("make a new plan", json.dumps(body))

    def test_the_plan_is_made_before_the_lock_not_in_execute(self) -> None:
        shown = self.preview_of({"form": "local"})
        asked = len(self.asked)
        seen: list[int] = []
        real = setup_endpoint.apply

        def watched(*args, **kwargs):
            seen.append(len(self.asked))
            return real(*args, **kwargs)
        with patch.object(setup_endpoint, "apply", watched):
            status, body = self.confirm("alex-phone", {"form": "local", "plan_digest": shown["preview"]["plan_digest"]}, shown["precondition_digest"])
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual(asked + 1, seen[0])                                                   # prepare looked up once; execute (apply) looked up no more

    def test_a_confirm_that_was_not_prepared_for_these_parameters_is_refused(self) -> None:
        before = self.config.read_bytes()
        with patch.object(self.service.admin, "_prepare_telemetry", lambda *_args: None):
            with self.assertRaises(Exception) as caught:
                self.service.admin._x_telemetry(self.principal("alex-phone"), ENDPOINT, {"form": "local"})
        self.assertIn("make a new preview", str(caught.exception).lower())                    # mutant: execute plans for itself or proceeds without a plan
        self.assertEqual(before, self.config.read_bytes())

    # ------------------------------------------------------------------------------------------ who may, and what is accepted
    def test_a_member_and_no_principal_are_refused_and_nothing_is_written(self) -> None:
        params = {"form": "machine", "machine": "example-machine", "service": "model-a"}
        shown = self.preview_of(params)
        before = self.config.read_bytes()
        self.assertEqual(403, self.preview("team-phone", "admin.endpoints.telemetry", ENDPOINT, params)[0])       # mutant: the intent is left out of the admin list
        status, _body = self.confirm("team-phone", params, shown["precondition_digest"], key="telemetry-member")
        self.assertEqual(403, status)
        envelope = self.service.new_envelope("admin.endpoints.telemetry", ENDPOINT, params, idempotency_key="telemetry-none", precondition_digest=shown["precondition_digest"])
        status, _headers, _body = self.post(envelope, None)
        self.assertIn(status, (401, 403))
        status, _headers, _body = self.get(f"/api/v1/admin/preview?type=admin.endpoints.telemetry&target={ENDPOINT}&params=%7B%7D")
        self.assertIn(status, (401, 403))
        self.assertEqual(before, self.config.read_bytes())

    def test_the_parameters_are_checked_and_no_unit_name_is_accepted(self) -> None:
        for bad in ({}, {"form": "other"}, {"form": "local", "unit": UNIT}, {"form": "local", "machine": "m"}, {"form": "machine"}, {"form": "machine", "machine": "Bad Name", "service": "a"},
                    {"form": "machine", "machine": "m", "service": "model.service"}, {"form": "local", "reason": "x" * 201}, {"form": "local", "plan_digest": "abc"}):
            with self.subTest(params=bad):
                self.assertEqual(400, self.preview("alex-phone", "admin.endpoints.telemetry", ENDPOINT, bad)[0])      # mutant: params not checked -> 200
        self.assertEqual(400, self.preview("alex-phone", "admin.endpoints.telemetry", "Not An Id", {"form": "local"})[0])

    def test_an_unknown_endpoint_is_blocked_with_the_commands_words(self) -> None:
        status, shown = self.preview("alex-phone", "admin.endpoints.telemetry", "no-such", {"form": "machine", "machine": "example-machine", "service": "model-a"})
        self.assertEqual(200, status, shown)
        self.assertIn("No model server called 'no-such' is configured", shown["preview"]["blocked"])

    def test_with_no_controller_the_preview_is_blocked(self) -> None:
        self.service.admin.machine_controller = lambda: None
        shown = self.preview_of({"form": "local"})
        self.assertIn("not running in this process", shown["preview"]["blocked"])             # mutant: facts or preview raise on missing settings -> 500

    # ------------------------------------------------------------------------------------------ the read
    def test_the_overview_shows_each_form_and_none(self) -> None:
        status, view = self.overview("alex-phone")
        self.assertEqual(200, status, view)
        self.assertEqual({"sources": {ENDPOINT: None}, "readable": True}, view["telemetry"])      # mutant: a missing entry is shown as something
        body = json.loads(self.config.read_text())
        body["qualification_service_units"] = {ENDPOINT: {"unit": UNIT, "system": True, "container": BOX}}
        self.config.write_text(json.dumps(body, indent=2) + "\n")
        self.assertEqual({ENDPOINT: {"form": "local", "unit": UNIT, "system": True, "container": BOX}}, self.overview("alex-phone")[1]["telemetry"]["sources"])
        body["qualification_service_units"] = {ENDPOINT: {"unit": UNIT, "system": False}}
        self.config.write_text(json.dumps(body, indent=2) + "\n")
        self.assertEqual({ENDPOINT: {"form": "local", "unit": UNIT, "system": False, "container": None}}, self.overview("alex-phone")[1]["telemetry"]["sources"])
        body["qualification_service_units"] = {ENDPOINT: {"machine": "example-machine", "service": "model-a"}}
        self.config.write_text(json.dumps(body, indent=2) + "\n")
        self.assertEqual({ENDPOINT: {"form": "machine", "machine": "example-machine", "service": "model-a"}}, self.overview("alex-phone")[1]["telemetry"]["sources"])
        self.config.write_text("{ not json")
        self.assertEqual({"sources": {}, "readable": False}, self.overview("alex-phone")[1]["telemetry"])      # never raises

    def test_the_overview_is_not_on_a_member_route(self) -> None:
        status, _view = self.overview("team-phone")
        self.assertEqual(403, status)

    def test_status_shows_no_telemetry_line_and_admin_does(self) -> None:
        templates = Path(setup_endpoint.__file__).parent / "templates"
        status_js = (templates / "status.js").read_text()
        self.assertNotIn("telemetry:", status_js.split("Fleet.mount(", 1)[1].split(")", 1)[0])    # mutant: Status passes the option
        self.assertIn("telemetry:{source:telemetrySource,change:changeTelemetry}", (templates / "admin.js").read_text())
        fleet_js = (templates / "fleet.js").read_text()
        self.assertIn("const telemetry=host&&host.telemetry;", fleet_js)
        self.assertIn("if(!telemetry||typeof telemetry.source!=='function')return;", fleet_js)


if __name__ == "__main__":
    unittest.main()
