"""SOL-MAX H-05 h05g2b: the Admin intent ``admin.certificates.replace`` (a model server's pin, replaced from a fingerprint).

The preview reads the server (a real TLS test server on 127.0.0.1, connections to the private test address redirected; never a real network) and shows the fingerprint it presents; confirming
writes from that plan with no second network read, and only if the configuration and the stored pin are still what the plan read.  Each test names the mutant it fails under.
"""
from __future__ import annotations

import json
import socket
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import certificates_cli
from forgecommand.config import Settings
from tests import fast_fixtures
from tests import test_setup_endpoint_pinning as pinning
from tests.admin_world import AdminWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class _Controller:
    """What the Admin service needs of a running controller: its settings, read afresh from the configuration."""

    def __init__(self, root: Path) -> None:
        self.root = root

    @property
    def settings(self) -> Settings:
        return Settings.from_root(self.root)


class ReplaceFromTheAdminPage(AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        real_connect = socket.create_connection
        self.helper = pinning.Pinning("run")               # the model server, the redirect and the first pin, made the way the command-line tests make them
        self.helper.setUp()
        self.addCleanup(self.helper.doCleanups)
        redirect = socket.create_connection

        def routed_or_real(address, *args, **kwargs):          # the page's own HTTP client talks to a local test port: only the model server's address is redirected
            return (redirect if address in self.helper.routes else real_connect)(address, *args, **kwargs)
        patcher = patch("socket.create_connection", routed_or_real)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.first = pinning.make_leaf("model-server")
        self.server = self.helper.serve(self.first)
        status, plan = self.helper.real_add("--fingerprint", self.first.digest, "--plan")
        self.assertEqual(4, status, plan)
        status, done = self.helper.real_add("--fingerprint", self.first.digest, "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.root = self.helper.root
        self.config = self.helper.config
        self.controller = _Controller(self.root)
        self.service.admin.machine_controller = lambda: self.controller
        self.assertEqual(200, self.start_session()[0])
        self.target = f"pin:{self.first.digest}"
        self.second = pinning.make_leaf("model-server", ips=(pinning.ADDRESS, "10.42.0.10"))

    def pins(self) -> set[str]:
        return {row["id"] for row in certificates_cli.list_certificates(self.controller.settings)["certificates"]}

    def records(self) -> list[dict]:
        return [json.loads(path.read_text()) for path in sorted((Path(self.controller.settings.runtime_dir) / "certificate-changes").glob("*/record.json"))]

    def confirm(self, device: str, target: str, params: dict, digest: str, key: str = "replace-1") -> tuple[int, dict]:
        envelope = self.service.new_envelope("admin.certificates.replace", target, params, idempotency_key=key, precondition_digest=digest)
        status, _headers, body = self.post(envelope, self.people[device])
        return status, body

    def test_the_preview_shows_the_fingerprint_the_server_presents_and_a_digest(self) -> None:
        self.server.replace(self.helper.files, self.second)
        before = self.config.read_bytes()
        status, shown = self.preview("alex-phone", "admin.certificates.replace", self.target, {"fingerprint": self.second.digest})
        self.assertEqual(200, status, shown)
        preview = shown["preview"]
        self.assertIsNone(preview["blocked"])
        self.assertEqual(f"Replace {self.target}", preview["title"])
        self.assertEqual("Replace the pin", preview["confirm_label"])
        words = " ".join(preview["changes"])
        self.assertIn(self.second.digest[:16], words)                 # mutant: the preview leaves out the presented fingerprint -> missing
        self.assertIn(self.first.digest[:16], words)
        self.assertIn(f"{pinning.ADDRESS}:{pinning.PORT}", words)     # mutant: the rewritten entries are not listed -> missing
        self.assertIn("forgecommand certificates replace", words)      # mutant: the command line's other anchors are not named -> missing
        self.assertRegex(shown["precondition_digest"], r"^[0-9a-f]{64}$")
        self.assertEqual(before, self.config.read_bytes())            # a preview changes nothing

    def test_facts_are_local_only_and_bind_the_entries_and_the_stored_pin(self) -> None:
        admin = self.service.admin
        with patch("socket.create_connection", side_effect=AssertionError("the network was used")):          # mutant: facts call plan_replacement -> AssertionError (or a swallowed problem)
            facts = admin._f_replace(self.target, {"fingerprint": self.second.digest.upper()})
            self.assertEqual({"id": self.target, "fingerprint": self.second.digest, "pin_stored": True}, {key: facts[key] for key in ("id", "fingerprint", "pin_stored")})
            self.assertRegex(facts["entries_digest"], r"^[0-9a-f]{64}$")
            body = json.loads(self.config.read_text())
            body["inference_network_policy"]["tls"][0]["port"] = pinning.PORT + 1                              # an entry that uses the pin changes
            self.config.write_text(json.dumps(body, indent=2) + "\n")
            self.assertNotEqual(facts["entries_digest"], admin._f_replace(self.target, {"fingerprint": self.second.digest})["entries_digest"])   # mutant: digest of the whole file's name only -> equal
            admin.machine_controller = lambda: None
            self.assertIn("not running in this process", admin._f_replace(self.target, {"fingerprint": self.second.digest})["problem"])           # never raises

    def test_confirming_replaces_the_pin_and_records_it(self) -> None:
        self.server.replace(self.helper.files, self.second)
        status, shown = self.preview("alex-phone", "admin.certificates.replace", self.target, {"fingerprint": self.second.digest})
        self.assertEqual(200, status, shown)
        status, body = self.confirm("alex-phone", self.target, {"fingerprint": self.second.digest}, shown["precondition_digest"])
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)                              # mutant: execute returns without confirming -> not replaced
        self.assertIn(f"pin:{self.second.digest}", self.pins())
        self.assertEqual([{"address": pinning.ADDRESS, "port": pinning.PORT, "mode": "pinned", "pin_sha256": self.second.digest}],
                         json.loads(self.config.read_text())["inference_network_policy"]["tls"])
        (record,) = self.records()
        self.assertEqual(("certificates replace", "completed", self.first.digest, self.second.digest), (record["action"], record["status"], record["old_sha256"], record["new_sha256"]))
        self.assertTrue(record["actor"])                                                                       # mutant: actor passed empty -> refused before replacing

    def test_the_execute_step_makes_no_network_read_only_prepare_and_preview_do(self) -> None:
        self.server.replace(self.helper.files, self.second)
        status, shown = self.preview("alex-phone", "admin.certificates.replace", self.target, {"fingerprint": self.second.digest})
        self.assertEqual(200, status, shown)
        seen: list[tuple[int, int]] = []
        planned: list[str] = []
        real_confirm, real_plan = certificates_cli.confirm_prepared_replacement, certificates_cli.plan_replacement

        def watched_confirm(*args, **kwargs):
            start = self.server.connections
            try:
                return real_confirm(*args, **kwargs)
            finally:
                seen.append((start, self.server.connections))

        def watched_plan(*args, **kwargs):
            planned.append("plan")
            return real_plan(*args, **kwargs)
        with patch.object(certificates_cli, "confirm_prepared_replacement", watched_confirm), patch.object(certificates_cli, "plan_replacement", watched_plan):
            status, body = self.confirm("alex-phone", self.target, {"fingerprint": self.second.digest}, shown["precondition_digest"])
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual(1, len(seen))                                  # mutant: execute calls confirm_replacement (which re-plans in the lock) -> no prepared confirm seen
        self.assertEqual(seen[0][0], seen[0][1])                         # mutant: the locked step reads the server again -> connections grow
        self.assertEqual(["plan"], planned)                             # exactly one plan, made by prepare, before the lock

    def test_a_configuration_edited_between_prepare_and_execute_is_refused_stale_and_left_alone(self) -> None:
        self.server.replace(self.helper.files, self.second)
        status, shown = self.preview("alex-phone", "admin.certificates.replace", self.target, {"fingerprint": self.second.digest})
        self.assertEqual(200, status, shown)
        real = certificates_cli.confirm_prepared_replacement
        edited: list[bytes] = []

        def edit_then_confirm(*args, **kwargs):
            edited.append(self.config.read_bytes() + b"\n")
            self.config.write_bytes(edited[0])                           # someone saves the file after the server was read
            return real(*args, **kwargs)
        with patch.object(certificates_cli, "confirm_prepared_replacement", edit_then_confirm):
            status, body = self.confirm("alex-phone", self.target, {"fingerprint": self.second.digest}, shown["precondition_digest"])
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)                           # mutant: the locked step does not compare the file's digest -> replaced over the edit
        self.assertEqual(edited[0], self.config.read_bytes())            # untouched, not put back to an older copy
        self.assertEqual({f"{self.first.digest}.pem"}, {path.name for path in self.helper.trust_files()})        # no new trust file
        self.assertIn("make a new plan", json.dumps(body))                                                      # the plan-stale words
        self.assertEqual("failed", self.records()[0]["status"])

    def test_a_server_presenting_another_fingerprint_is_blocked_with_the_commands_words(self) -> None:
        self.server.replace(self.helper.files, self.second)
        wrong = "ab" * 32
        status, shown = self.preview("alex-phone", "admin.certificates.replace", self.target, {"fingerprint": wrong})
        self.assertEqual(200, status, shown)
        self.assertIn("presents a certificate with fingerprint", shown["preview"]["blocked"])                  # mutant: the refusal's words are dropped -> blocked is empty
        before = self.config.read_bytes()
        status, body = self.confirm("alex-phone", self.target, {"fingerprint": wrong}, shown["precondition_digest"])
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual(before, self.config.read_bytes())

    def test_a_confirm_that_was_not_prepared_for_these_parameters_is_refused(self) -> None:
        self.server.replace(self.helper.files, self.second)
        status, shown = self.preview("alex-phone", "admin.certificates.replace", self.target, {"fingerprint": self.second.digest})
        before = self.config.read_bytes()
        with patch.object(self.service.admin, "_prepare_certificate_replace", lambda *_args: None):               # prepare did not run
            principal = self.people["alex-phone"]
            with self.assertRaises(Exception) as caught:
                self.service.admin._x_replace(principal, self.target, {"fingerprint": self.second.digest})
        self.assertIn("make a new preview", str(caught.exception).lower())                                     # mutant: execute plans for itself or proceeds without a plan -> no refusal
        self.assertEqual(before, self.config.read_bytes())

    def test_a_target_that_is_not_a_pin_is_refused_naming_the_other_command(self) -> None:
        params = {"fingerprint": self.second.digest}
        for target, words in (("listener", "certificates renew"), ("machine-ca", "certificates renew"), ("front:model-host", "certificates renew"), ("inference-client:model-host", "certificates renew"),
                              ("everything", "certificates list"), ("pin:abc", "certificates list")):
            with self.subTest(target=target):
                status, body = self.preview("alex-phone", "admin.certificates.replace", target, params)
                self.assertEqual(400, status, body)                                                           # mutant: validate accepts any target -> 200
                self.assertIn(words, json.dumps(body))
        for bad in ({}, {"fingerprint": "xyz"}, {"fingerprint": self.second.digest, "pem": "/x"}):
            with self.subTest(params=bad):
                self.assertEqual(400, self.preview("alex-phone", "admin.certificates.replace", self.target, bad)[0])   # mutant: params not checked -> 200

    def test_an_unknown_pin_is_blocked_and_with_no_controller_the_preview_is_blocked(self) -> None:
        status, shown = self.preview("alex-phone", "admin.certificates.replace", "pin:" + "c" * 64, {"fingerprint": self.second.digest})
        self.assertEqual(200, status, shown)
        self.assertIn("No pin", shown["preview"]["blocked"])
        self.service.admin.machine_controller = lambda: None
        status, shown = self.preview("alex-phone", "admin.certificates.replace", self.target, {"fingerprint": self.second.digest})
        self.assertEqual(200, status, shown)
        self.assertIn("not running in this process", shown["preview"]["blocked"])                              # mutant: facts or preview raise on missing settings -> 500
        status, body = self.confirm("alex-phone", self.target, {"fingerprint": self.second.digest}, shown["precondition_digest"])
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)

    def test_an_operator_is_refused_the_preview_and_the_change(self) -> None:
        self.server.replace(self.helper.files, self.second)
        params = {"fingerprint": self.second.digest}
        self.assertEqual(403, self.preview("team-phone", "admin.certificates.replace", self.target, params)[0])   # mutant: intent left out of the admin-change list -> not 403
        status, shown = self.preview("alex-phone", "admin.certificates.replace", self.target, params)
        before = self.config.read_bytes()
        status, _body = self.confirm("team-phone", self.target, params, shown["precondition_digest"], key="replace-op")
        self.assertEqual(403, status)
        self.assertEqual(before, self.config.read_bytes())


if __name__ == "__main__":
    unittest.main()
