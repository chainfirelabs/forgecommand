"""Stage 18a: the machine enrollment commands at the workstation (`machine code`, `pending`, `approve`, `refuse`, `revoke`, and the enrollment facts in `list` and `show`): plain English with
the next exact command, the code shown once and kept out of the log, JSON additive and opt-in.  Real OpenSSL."""
from __future__ import annotations

import json
import os
import shutil
import unittest
from unittest.mock import patch

from forgecommand import operator_commands as oc
from forgecommand import service
from forgecommand.worker.identity import WorkerIdentity
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_account_cli import CliWorld
from tests.worker_world import good_report


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


@unittest.skipIf(shutil.which("openssl") is None, "the OpenSSL command-line tool is not installed")
class MachineCliWorld(CliWorld):
    def setUp(self) -> None:
        super().setUp()
        # The test job itself (its model, sandbox and judging) is tested with a real worker elsewhere; here approval only has to record the decision and offer it.
        offered = patch("forgecommand.machine_test.MachineTest.begin", lambda self, machine_id: "mt-offered-by-the-test")
        offered.start()
        self.addCleanup(offered.stop)

    def enroll(self, machine_id: str = "example-machine") -> str:
        issued = self.controller.create_enrollment_code(machine_id, actor="test-admin")
        identity = WorkerIdentity(self.state_dir.parent / f"identity-{machine_id}")
        self.controller.enrollment.enroll(issued["code"], identity.make_request(), good_report())
        return machine_id

    def logged(self) -> str:
        found = sorted((self.root / ".runtime" / "logs" / "cli").glob("cli-*.jsonl")) if (self.root / ".runtime" / "logs" / "cli").is_dir() else []
        return "\n".join(path.read_text() for path in found)


class CodeCommandTests(MachineCliWorld):
    def test_a_code_is_shown_once_in_plain_words_with_the_exact_command_for_the_machine(self) -> None:
        code, out, err = self.cli("machine", "code", "create", "--machine-id", "example-machine", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("Enrollment code created for example-machine. Copy it now: it is shown only once", out)
        line = next(item for item in out.splitlines() if item.strip().startswith("fcw1."))
        secret = line.strip().split(".")[2]
        self.assertIn("It works once and is valid until", out)
        self.assertIn("printf '%s' '" + line.strip() + "' | forgecommand-worker enroll --controller worker.example.test:PORT --code -", out)
        self.assertNotIn("--code " + line.strip(), out, "the code is never given as a command-line argument of the worker program")
        self.assertIn("What to do next:", out)
        self.assertIn("forgecommand machine pending", out)
        self.assertIn("forgecommand machine code revoke --token", out)
        self.assertNotIn('"enrollment_secret"', out)
        self.assertIn("enrollment_secret", self.logged(), "the invocation was logged (so the check below means something)")
        self.assertNotIn(secret, self.logged(), "the code is kept out of the log")
        self.assertNotIn(secret, json.dumps([dict(row) for row in self.db.query("SELECT * FROM audit_events")]))
        for command in (item.split(": ", 1)[1] for item in out.splitlines() if "forgecommand machine code revoke" in item):
            self.assertEqual([], [token for token in oc.placeholder_tokens(command) if token not in {"PORT"}], command)

    def test_json_is_opt_in_and_additive(self) -> None:
        code, out, _err = self.cli("machine", "code", "create", "--machine-id", "example-machine", "--ttl", "30m")
        self.assertEqual(0, code)
        result = json.loads(out)
        self.assertEqual(("CREATED", "example-machine", 1800, True), (result["status"], result["machine_id"], result["valid_for_seconds"], result["secret_shown_once"]))
        self.assertTrue(result["enrollment_secret"].startswith("fcw1."))
        self.assertIn(result["enrollment_secret"], result["secret_worker_command"])
        self.assertNotIn(result["enrollment_secret"].split(".")[2], self.logged())

    def test_the_text_output_names_where_the_real_listener_address_is_shown(self) -> None:
        code, out, _err = self.cli("machine", "code", "create", "--machine-id", "example-machine", json_output=False)
        self.assertEqual(0, code)
        self.assertIn("replace worker.example.test:PORT with this controller's worker listener address", out)
        self.assertIn("Connected machines card", out)

    def test_a_second_code_a_bad_id_and_a_bad_lifetime_are_refused_plainly(self) -> None:
        self.assertEqual(0, self.cli("machine", "code", "create", "--machine-id", "example-machine")[0])
        code, out, _err = self.cli("machine", "code", "create", "--machine-id", "example-machine", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("already an unused code", out)
        self.assertIn("forgecommand machine code revoke --token", out)
        code, out, _err = self.cli("machine", "code", "create", "--machine-id", "Bad Name", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("lower-case letters, digits and dashes", out)
        code, out, _err = self.cli("machine", "code", "create", "--machine-id", "other-machine", "--ttl", "5s", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("between 1 minute and 7 days", out)

    def test_codes_are_listed_without_secrets_and_can_be_revoked(self) -> None:
        secret = json.loads(self.cli("machine", "code", "create", "--machine-id", "example-machine")[1])["enrollment_secret"]
        code, out, _err = self.cli("machine", "code", "list", json_output=False)
        self.assertEqual(0, code)
        self.assertIn("for example-machine: active", out)
        self.assertNotIn(secret.split(".")[2], out)
        token = self.db.query("SELECT token_id FROM enrollment_codes")[0]["token_id"]
        self.assertIn(f"forgecommand machine code revoke --token {token}", out)
        code, out, _err = self.cli("machine", "code", "revoke", "--token", token, json_output=False)
        self.assertEqual(0, code, out)
        self.assertIn("no machine can enroll with it", out)
        self.assertIn("forgecommand machine code create --machine-id example-machine", out)
        code, out, _err = self.cli("machine", "code", "revoke", "--token", token, json_output=False)
        self.assertEqual(1, code)
        self.assertIn("already revoked", out)

    def test_an_empty_list_says_so(self) -> None:
        code, out, _err = self.cli("machine", "code", "list", json_output=False)
        self.assertEqual(0, code)
        self.assertIn("Enrollment codes: 0", out)


class WorkerListenerAddressTests(MachineCliWorld):
    """The command line prints the real worker-listener address when the running controller left a record of it."""

    def codes(self) -> int:
        return len(self.controller.enrollment.list_codes())

    def test_the_record_round_trips_and_a_stale_or_malformed_one_is_unknown(self) -> None:
        directory = self.state_dir
        self.assertIsNone(service.read_worker_listener_record(directory))
        service.write_worker_listener_record(directory, ["192.0.2.10:9443", "worker.example.test:9443"])
        self.assertEqual(("192.0.2.10:9443", "worker.example.test:9443"), service.read_worker_listener_record(directory))
        self.assertEqual(0o600, (directory / service.WORKER_LISTENER_RECORD).stat().st_mode & 0o777)
        service.write_worker_listener_record(directory, [])
        self.assertEqual((), service.read_worker_listener_record(directory))
        record = directory / service.WORKER_LISTENER_RECORD
        record.write_text(json.dumps({"pid": 2 ** 22 + 12345678, "addresses": ["192.0.2.10:9443"]}))
        self.assertIsNone(service.read_worker_listener_record(directory), "a record of a controller that is gone is not believed")
        for bad in ("not json", json.dumps({"pid": os.getpid()}), json.dumps({"pid": os.getpid(), "addresses": "x"}), json.dumps({"pid": os.getpid(), "addresses": [3]})):
            record.write_text(bad)
            self.assertIsNone(service.read_worker_listener_record(directory), bad)
        service.write_worker_listener_record(directory, ["192.0.2.10:9443"])
        service.clear_worker_listener_record(directory)
        self.assertIsNone(service.read_worker_listener_record(directory))

    def test_create_prints_the_real_command_when_the_controller_recorded_its_address(self) -> None:
        service.write_worker_listener_record(self.state_dir, ["192.0.2.10:9443"])
        code, out, err = self.cli("machine", "code", "create", "--machine-id", "example-machine", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("--controller 192.0.2.10:9443 --code -", out)
        self.assertNotIn("worker.example.test:PORT", out)
        self.assertNotIn("replace", out)
        result = json.loads(self.cli("machine", "code", "create", "--machine-id", "other-machine")[1])
        self.assertEqual(["192.0.2.10:9443"], result["worker_listener_addresses"])
        self.assertIn("--controller 192.0.2.10:9443", result["secret_worker_command"])
        self.assertEqual([result["secret_worker_command"]], result["worker_commands"])

    def test_several_addresses_list_one_command_each(self) -> None:
        service.write_worker_listener_record(self.state_dir, ["192.0.2.10:9443", "192.0.2.11:9443"])
        code, out, _err = self.cli("machine", "code", "create", "--machine-id", "example-machine", json_output=False)
        self.assertEqual(0, code)
        self.assertIn("--controller 192.0.2.10:9443", out)
        self.assertIn("--controller 192.0.2.11:9443", out)
        self.assertIn("reaches this controller by", out)

    def test_a_listener_that_is_off_refuses_before_anything_is_created(self) -> None:
        service.write_worker_listener_record(self.state_dir, [])
        before = self.codes()
        code, out, err = self.cli("machine", "code", "create", "--machine-id", "example-machine", json_output=False)
        self.assertNotEqual(0, code)
        self.assertIn("worker listener is off", out + err)
        self.assertIn("Nothing was changed.", out + err)
        self.assertEqual(before, self.codes())

    def test_with_no_record_the_placeholder_wording_stays(self) -> None:
        service.clear_worker_listener_record(self.state_dir)
        code, out, _err = self.cli("machine", "code", "create", "--machine-id", "example-machine", json_output=False)
        self.assertEqual(0, code)
        self.assertIn("replace worker.example.test:PORT", out)
        result = json.loads(self.cli("machine", "code", "create", "--machine-id", "other-machine")[1])
        self.assertNotIn("worker_listener_addresses", result)


class DecisionCommandTests(MachineCliWorld):
    def test_pending_shows_what_a_person_needs_and_the_commands_to_decide(self) -> None:
        self.enroll()
        code, out, err = self.cli("machine", "pending", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("Machines waiting for approval: 1", out)
        self.assertIn("example-machine", out)
        self.assertIn("passed: sandbox", out)
        self.assertIn("Model it serves: local-model is example-provider/example-model (answering)", out)
        self.assertIn("forgecommand machine approve --machine-id example-machine --trust-zone restricted", out)
        self.assertIn("forgecommand machine refuse --machine-id example-machine", out)
        self.assertNotIn("BEGIN", out)

    def test_nothing_pending_says_so(self) -> None:
        code, out, _err = self.cli("machine", "pending", json_output=False)
        self.assertEqual(0, code)
        self.assertIn("No machine is waiting for approval.", out)

    def test_approving_records_the_decision_and_says_what_comes_next(self) -> None:
        self.enroll()
        code, out, err = self.cli("machine", "approve", "--machine-id", "example-machine", "--trust-zone", "restricted", "--repository", REPOSITORY, "--concurrency", "2",
                                  "--actor", "operator", "--reason", "our build machine", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("Approval of example-machine is recorded (restricted, up to 2 steps at once", out)
        self.assertIn("test job", out)
        self.assertIn("forgecommand machine show --machine-id example-machine", out)
        row = self.db.query("SELECT * FROM machine_identities")[0]
        approval = json.loads(row["approval_json"])
        self.assertEqual(("restricted", [REPOSITORY], "PENDING"), (approval["trust_zone"], approval["repositories"], row["qualification"]))
        self.assertRegex(approval["approved_by"], r"^local:uid:\d+$")      # the workstation's own identity, never the typed label

    def test_the_workstation_user_is_an_administrator_so_managed_is_allowed(self) -> None:
        self.enroll()
        code, out, err = self.cli("machine", "approve", "--machine-id", "example-machine", "--trust-zone", "managed", "--repository", REPOSITORY, "--concurrency", "1",
                                  "--actor", "operator", "--reason", "ours")
        self.assertEqual(0, code, out + err)
        self.assertEqual("managed", json.loads(self.db.query("SELECT approval_json FROM machine_identities")[0][0])["trust_zone"])

    def test_an_unknown_repository_and_an_unknown_machine_are_refused(self) -> None:
        self.enroll()
        code, out, _err = self.cli("machine", "approve", "--machine-id", "example-machine", "--trust-zone", "restricted", "--repository", "no/such-repo", "--concurrency", "1",
                                   "--actor", "operator", "--reason", "x", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("does not know the repository", out)
        code, out, _err = self.cli("machine", "refuse", "--machine-id", "never-enrolled", "--actor", "operator", "--reason", "x", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("No machine called", out)

    def test_refusing_ends_it_and_names_how_to_enroll_again(self) -> None:
        self.enroll()
        code, out, err = self.cli("machine", "refuse", "--machine-id", "example-machine", "--actor", "operator", "--reason", "not ours", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("example-machine is refused", out)
        self.assertIn("forgecommand machine code create --machine-id example-machine-2", out)
        self.assertEqual("REFUSED", self.db.query("SELECT state FROM machine_identities")[0]["state"])

    def test_revoking_ends_access_and_says_what_a_running_step_needs(self) -> None:
        self.enroll()
        code, out, err = self.cli("machine", "revoke", "--machine-id", "example-machine", "--actor", "operator", "--reason", "retired", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("example-machine is revoked", out)
        self.assertEqual("REVOKED", self.db.query("SELECT state FROM machine_identities")[0]["state"])
        code, out, _err = self.cli("machine", "revoke", "--machine-id", "example-machine", "--actor", "operator", "--reason", "again", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("already revoked", out)


class ListAndShowTests(MachineCliWorld):
    def test_list_keeps_its_shape_and_adds_what_enrollment_knows(self) -> None:
        before = json.loads(self.cli("machine", "list")[1])
        self.assertEqual([{"machine_id": "local", "display_name": "Controller host", "enabled": True, "manifest_digest": None, "kind": "controller-host"}], before)
        self.enroll()
        rows = json.loads(self.cli("machine", "list")[1])
        self.assertEqual(before[0], rows[0], "the controller host's row is unchanged")
        enrolled = rows[1]
        self.assertEqual(("example-machine", "enrolled", False), (enrolled["machine_id"], enrolled["kind"], enrolled["enabled"]))
        self.assertEqual(("QUARANTINED", "waiting for approval"), (enrolled["enrollment"]["state"], enrolled["enrollment"]["status"]))
        code, out, _err = self.cli("machine", "list", json_output=False)
        self.assertEqual(0, code)
        self.assertIn("example-machine: no name (enrolled, no manifest yet), disabled", out)
        self.assertIn("Enrollment: waiting for approval; last heard from", out)
        self.assertIn("forgecommand machine show --machine-id example-machine", out)

    def test_show_gives_the_enrollment_facts_and_the_next_commands(self) -> None:
        self.enroll()
        code, out, err = self.cli("machine", "show", "--machine-id", "example-machine", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("Machine example-machine", out)
        self.assertIn("Enrollment: waiting for approval", out)
        self.assertIn("Its self-test:", out)
        self.assertIn("forgecommand machine approve --machine-id example-machine", out)
        result = json.loads(self.cli("machine", "show", "--machine-id", "example-machine")[1])
        self.assertEqual(("enrolled", None), (result["kind"], result["manifest"]))
        self.assertEqual("example-model", result["enrollment"]["endpoints"][0]["served_model_id"])
        self.assertEqual(1, self.cli("machine", "show", "--machine-id", "nobody-here")[0])


class ScopeAndWordsTests(unittest.TestCase):
    def test_the_new_scope_is_described_everywhere_scopes_are_listed(self) -> None:
        from pathlib import Path
        from forgecommand import render
        from forgecommand.intents import SCOPES
        self.assertIn("machine:approve", SCOPES)
        self.assertIn("machine:approve", render._SCOPE_WORDS)
        self.assertIn("machine:approve", (Path(render.__file__).parent / "cli.py").read_text(encoding="utf-8"), "the token issue help lists it")

    def test_the_timeline_has_words_for_every_machine_event(self) -> None:
        from forgecommand import timeline
        for name in ("MACHINE_CODE_CREATED", "MACHINE_CODE_REVOKED", "MACHINE_ENROLLED", "MACHINE_ENROLLMENT_REFUSED", "MACHINE_APPROVAL_RECORDED", "MACHINE_APPROVED", "MACHINE_TEST_FAILED",
                     "MACHINE_REFUSED", "MACHINE_REVOKED", "MACHINE_CERTIFICATE_RENEWED", "MACHINE_SILENT", "REMOTE_JOB_FENCED", "REMOTE_AUTOMATIC_RETRY",
                     "REMOTE_RECOVERED_WORK_RECEIVED", "REMOTE_RECOVERED_WORK_IMPORTED", "REMOTE_RECOVERED_WORK_REJECTED"):
            kind, sentence = timeline._EVENTS[name]
            self.assertIn(kind, timeline.KINDS)
            self.assertTrue(sentence.endswith("."), name)
            for forbidden in ("example-machine", "{machine", "{reason", "{details"):
                self.assertNotIn(forbidden, sentence)


if __name__ == "__main__":
    unittest.main()
