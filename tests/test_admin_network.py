"""FC-ADMIN-NETSTMT: the Admin intent ``admin.network.set`` replaces the plain-HTTP statement or switches plain HTTP off with ``setup endpoint network``'s plan and apply, bound to a digest.

Scratch root, no network, no live controller.  Each test names the mutant it fails under.
"""
from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from forgecommand import setup_endpoint_network as sen
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.test_admin_settings import _Controller
from tests.test_fc_nofile_nf3a_setting import BASE_CONFIG
from tests.test_fc_nofile_nf3b_setting import endpoint

INTENT = "admin.network.set"
OLD = "I accept unencrypted traffic to my model servers on my own network"
NEW = "A brand new secret sentence accepting plain http on the lab network"
LAN = "192.168.50.10"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class NetworkFromTheAdminPage(AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.config = self.root / "config" / "controller.json"
        self.config.parent.mkdir(parents=True)
        self.policy = {"private_targets": [LAN], "allow_plain_http": True, "acknowledgement": hashlib.sha256(OLD.encode()).hexdigest()}
        self.write(self.policy)
        (self.root / "config" / "policies.json").write_text(json.dumps({"profiles": {"personal_private": {}, "strict_team": {}}}))
        self.service.admin.machine_controller = lambda: _Controller(self.root)
        self.assertEqual(200, self.start_session()[0])
        self.service.admin.machines_overview = lambda principal=None: {}

    def write(self, policy: dict | None, *, off_machine_http: bool = False) -> None:
        items = [endpoint("local-model", "standard")]
        if off_machine_http:
            items.append({**endpoint("lan-model", "standard"), "url": f"http://{LAN}:8000/v1"})
        body = {**BASE_CONFIG, "inference_primary_endpoint_id": "local-model", "inference_endpoints": {"schema_version": "1.0", "endpoints": items}}
        if policy is not None:
            body["inference_network_policy"] = policy
        self.config.write_text(json.dumps(body, indent=2) + "\n")

    def body(self) -> dict:
        return json.loads(self.config.read_text())

    def records(self) -> list[dict]:
        return [json.loads(path.read_text()) for path in sorted((Path(_Controller(self.root).settings.runtime_dir) / sen.RECORD_NETWORK).glob("*/record.json"))]

    def preview_of(self, target: str, params: dict, device: str = "alex-phone") -> dict:
        status, shown = self.preview(device, INTENT, target, params)
        self.assertEqual(200, status, shown)
        return shown

    def confirm(self, target: str, params: dict, shown: dict, idem: str = "net-1", device: str = "alex-phone") -> tuple[int, dict]:
        envelope = self.service.new_envelope(INTENT, target, {**params, "plan_digest": shown["preview"]["plan_digest"]}, idempotency_key=idem, precondition_digest=shown["precondition_digest"])
        status, _headers, body = self.post(envelope, self.people[device])
        return status, body

    def test_overview_reads_the_policy_and_never_raises(self) -> None:
        view = self.service.admin.network_overview()
        self.assertTrue(view["readable"], view)
        self.assertEqual(("declared", True, True), (view["policy"], view["allow_plain_http"], view["acknowledgement_held"]))
        self.assertEqual([LAN], [item["target"] for item in view["private_targets"]])
        self.config.write_text("{not json")
        self.assertFalse(self.service.admin.network_overview()["readable"])        # mutant: the overview raises

    def test_the_statement_is_replaced_and_its_text_is_kept_nowhere(self) -> None:
        before = self.config.read_bytes()
        params = {"statement": NEW, "reason": "scratch"}
        shown = self.preview_of("statement", params)
        self.assertIsNone(shown["preview"]["blocked"], shown)
        self.assertEqual(before, self.config.read_bytes())                        # a preview changes nothing
        status, body = self.confirm("statement", params, shown)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual(sen.se._statement_digest(NEW), self.body()["inference_network_policy"]["acknowledgement"])   # noqa: SLF001 - the stored acknowledgement is this private digest; mutant: not applied
        self.assertTrue(self.body()["inference_network_policy"]["allow_plain_http"])
        (record,) = self.records()
        self.assertEqual("scratch", record["inputs"]["reason"])
        for text in (json.dumps(shown), json.dumps(body), json.dumps(record)):
            self.assertNotIn(NEW, text)                                           # mutant: the statement text is echoed or stored
        self.assertNotIn(NEW, self.config.read_text())

    def test_plain_http_is_switched_off(self) -> None:
        shown = self.preview_of("clear_plain_http", {"reason": "done with it"})
        self.assertIsNone(shown["preview"]["blocked"], shown)
        status, body = self.confirm("clear_plain_http", {"reason": "done with it"}, shown)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        policy = self.body()["inference_network_policy"]
        self.assertEqual((False, [LAN]), (policy["allow_plain_http"], policy["private_targets"]))
        self.assertNotIn("acknowledgement", policy)

    def test_switching_off_is_refused_while_an_off_machine_http_server_exists(self) -> None:
        self.write(self.policy, off_machine_http=True)
        before = self.config.read_bytes()
        blocked = self.preview_of("clear_plain_http", {})["preview"]["blocked"]
        self.assertIn("lan-model", blocked)
        self.assertIn("plain http://", blocked)
        self.assertEqual(before, self.config.read_bytes())

    def test_a_stale_digest_is_refused(self) -> None:
        params = {"statement": NEW}
        shown = self.preview_of("statement", params)
        shown["preview"]["plan_digest"] = "0" * 64
        status, body = self.confirm("statement", params, shown)
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertIn("preview", json.dumps(body).lower())
        self.assertEqual(hashlib.sha256(OLD.encode()).hexdigest(), self.body()["inference_network_policy"]["acknowledgement"])

    def test_a_changed_file_after_the_preview_is_refused(self) -> None:
        params = {"statement": NEW}
        shown = self.preview_of("statement", params)
        self.write({**self.policy, "private_targets": [LAN, "192.168.50.11"]})
        before = self.config.read_bytes()
        _status, body = self.confirm("statement", params, shown)
        self.assertNotEqual("SUCCEEDED", body.get("outcome"), body)
        self.assertEqual(before, self.config.read_bytes())

    def test_a_member_is_refused(self) -> None:
        shown = self.preview_of("statement", {"statement": NEW})
        before = self.config.read_bytes()
        self.assertEqual(403, self.preview("team-phone", INTENT, "statement", {"statement": NEW})[0])
        status, _body = self.confirm("statement", {"statement": NEW}, shown, "member", "team-phone")
        self.assertEqual(403, status)
        self.assertEqual(before, self.config.read_bytes())

    def test_no_policy_refuses_a_statement_in_words(self) -> None:
        self.write(None)
        blocked = self.preview_of("statement", {"statement": NEW})["preview"]["blocked"]
        self.assertIn("no inference network policy", blocked)
        self.assertNotIn("inference_network_policy", self.config.read_text())

    def test_bad_input_is_refused(self) -> None:
        for target, params in (("remove_target", {}), ("statement", {}), ("statement", {"statement": "  "}), ("statement", {"statement": "a\nb"}), ("statement", {"statement": "x" * 601}),
                               ("clear_plain_http", {"statement": NEW}), ("statement", {"statement": NEW, "reason": "x" * 201}), ("statement", {"statement": NEW, "extra": 1})):
            with self.subTest(target=target, params=params):
                status, _shown = self.preview("alex-phone", INTENT, target, params)
                self.assertEqual(400, status)


if __name__ == "__main__":
    unittest.main()
