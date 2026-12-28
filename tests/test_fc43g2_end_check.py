"""FC-43g2: the end check of an attempt that ran on a remote machine, and the per-machine baseline (schema 83).

* A remote attempt (its capacity claim names a machine other than ``local``) is never observed by the controller: its end check reads the identity the machine's worker sent with its finish.
* The served model and the catalog digest are compared with the Fleet's manifest endpoint; harness, configuration and build with the machine's baseline, and are "not compared" without one.
* Absent, malformed, unbound or incomplete is UNCONFIRMED ("the machine did not say which model it served at the end of this work"); a mismatch holds ``<endpoint_id>@<machine_id>`` only.
* A baseline is recorded with a passed test job, replaced by a newer one, and every replacement is an append-only event.
* The local end check is unchanged.  Everything runs in a throwaway tree over a fake model server; nothing live is touched.
"""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

from forgecommand import end_check, remote_identity
from forgecommand import endpoint_hold as hold
from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from forgecommand.errors import ConfigurationError
from forgecommand.worker_protocol import ProtocolError
from forgecommand.worker_service import WorkerService
from tests.schema_downgrade import drop_schema84_objects
from tests.test_fc43_end_check import EndWorld
from tests.test_model_change import ENDPOINT, setUpModule  # noqa: F401  (setUpModule is picked up by unittest)

MACHINE, OTHER = "machine-one", "machine-two"
NAME = "worker-endpoint"
SAID = "the machine did not say which model it served at the end of this work"
STAMP = "2026-11-06T10:00:00+00:00"
UNCOMPARED = ["harness_digest", "config_digest", "build"]


class RemoteWorld(EndWorld):
    counter = 0

    def add_machine(self, machine_id: str, *, approval: dict | None = None) -> None:
        model = self.controller.settings.endpoint(ENDPOINT).model_identity
        token = f"t{len(machine_id):02d}{machine_id[-3:]}"[:6].lower().replace("-", "x")
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO enrollment_codes(token_id,machine_id,secret_sha256,ca_fingerprint,state,created_at,created_by,expires_at,used_at) VALUES(?,?,?,?,'USED',?,?,?,?)",
                               (token, machine_id, "a" * 64, "b" * 64, STAMP, "admin", STAMP, STAMP))
            connection.execute("INSERT INTO machine_identities(machine_id,state,qualification,token_id,enrolled_at,state_changed_at,approval_json,facts_json,endpoints_json) VALUES(?,?,?,?,?,?,?,?,?)",
                               (machine_id, "APPROVED" if approval is None else "QUARANTINED", "PASSED" if approval is None else "PENDING", token, STAMP, STAMP, "{}" if approval is None else json.dumps(approval),
                                "{}" if approval is None else json.dumps({"os": "linux", "arch": "x86_64", "cpu_cores": 4, "memory_mib": 8192, "gpu_count": 0}),
                                json.dumps([{"name": NAME, "model_identity": model, "healthy": True}])))

    def ensure_machine(self, machine_id: str) -> None:
        if not self.controller.db.query("SELECT 1 FROM machine_identities WHERE machine_id=?", (machine_id,)):
            self.add_machine(machine_id)

    def manifest_identity(self, attempt_id: str) -> dict:
        """The identity the Fleet's manifest endpoint records (what a machine serving the qualified model shows)."""
        with self.controller.db.transaction(immediate=False) as connection:
            _endpoint, _fleet, manifest = end_check._qualified_endpoint(connection, attempt_id)
        return {"served_model_id": manifest["model"], "catalog_digest": manifest["catalog_digest"], "harness_digest": manifest["harness_digest"],
                "config_digest": manifest["config_digest"], "build": manifest["build"]}

    def make_remote(self, receipt: dict, machine_id: str, identity, *, dispatch_id: str | None = None, state: str = "FINISHED") -> str:
        """Make the attempt a remote one: its claim names the machine, and the machine's finished job carries ``identity`` (a dict, raw text for a damaged value, or None)."""
        self.ensure_machine(machine_id)
        attempt_id = receipt["attempt_id"]
        row = self.controller.db.query("SELECT task_id,dispatch_id FROM attempts WHERE attempt_id=?", (attempt_id,))[0]
        stored = identity if isinstance(identity, str) or identity is None else json.dumps(identity, sort_keys=True)
        job_id = f"job-{attempt_id}"
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE capability_claims SET machine_id=? WHERE attempt_id=?", (machine_id, attempt_id))
            connection.execute(
                "INSERT INTO worker_jobs(job_id,kind,machine_id,task_id,attempt_id,dispatch_id,runner_id,lease_id,state,endpoint_name,base_sha,packet_sha256,offered_at,finished_at,manifest_json,"
                "manifest_digest) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (job_id, "STEP", machine_id, row["task_id"], attempt_id, dispatch_id or row["dispatch_id"], f"runner-{job_id}", f"lease-{job_id}", state, NAME, "a" * 40, "b" * 64, STAMP,
                 STAMP if state == "FINISHED" else None, "{}" if state == "FINISHED" else None, "c" * 64 if state == "FINISHED" else None))
            if stored is not None:
                connection.execute("INSERT INTO worker_job_end_identities(job_id,identity_json,recorded_at) VALUES(?,?,?)", (job_id, stored, STAMP))
        return job_id

    def add_test_job(self, machine_id: str, job_id: str, identity) -> None:
        self.ensure_machine(machine_id)
        with self.controller.db.transaction() as connection:
            connection.execute(
                "INSERT INTO worker_jobs(job_id,kind,machine_id,state,endpoint_name,base_sha,packet_sha256,dispatch_id,runner_id,offered_at,finished_at,manifest_json,manifest_digest) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (job_id, "MACHINE_TEST", machine_id, "FINISHED", NAME, "a" * 40, "b" * 64, job_id, f"runner-{job_id}", STAMP, STAMP, "{}", "c" * 64))
            if identity is not None:
                connection.execute("INSERT INTO worker_job_end_identities(job_id,identity_json,recorded_at) VALUES(?,?,?)", (job_id, json.dumps(identity, sort_keys=True), STAMP))

    def record(self, machine_id: str, job_id: str, at: str = STAMP) -> bool:
        with self.controller.db.transaction() as connection:
            return remote_identity.record_baseline(connection, self.controller.settings, machine_id=machine_id, job_id=job_id, at=at)

    def baselines(self) -> list[dict]:
        return [dict(row) for row in self.controller.db.query("SELECT * FROM machine_endpoint_baselines")]

    def baseline_events(self) -> list[tuple[str, str, str | None]]:
        return [(row["event"], row["job_id"], row["replaced_job_id"]) for row in self.controller.db.query("SELECT * FROM machine_endpoint_baseline_events ORDER BY event_id")]

    def hold_keys(self) -> list[str]:
        return [row["endpoint_id"] for row in self.controller.db.query("SELECT endpoint_id FROM endpoint_holds WHERE released_at IS NULL ORDER BY endpoint_id")]

    def refuses(self, endpoint_id: str, machine_id: str | None) -> hold.EndpointHeld | None:
        with self.controller.db.transaction(immediate=False) as connection:
            try:
                hold.refuse_if_held(connection, endpoint_id, machine_id)
            except hold.EndpointHeld as refused:
                return refused
        return None

    def run_remote(self, identity, machine_id: str = MACHINE, **kwargs) -> tuple[dict, str]:
        receipt = self.start()
        self.make_remote(receipt, machine_id, identity(self, receipt["attempt_id"]) if callable(identity) else identity, **kwargs)
        return receipt, self.finish(receipt)


class RemoteEndCheckTests(RemoteWorld):
    def test_a_matching_remote_identity_settles_match_and_the_controllers_own_server_is_never_read(self) -> None:
        receipt, answer = self.run_remote(lambda world, attempt: world.manifest_identity(attempt))
        attempt_id = receipt["attempt_id"]
        self.assertEqual("accepted", answer)
        self.assertEqual("MATCH", self.outcome(attempt_id))
        self.assertIsNone(self.trust(attempt_id))
        self.assertIsNone(self.held())
        self.assertEqual([], self.hold_keys())
        self.assertEqual([], self.seen_writer_free, "the controller read no server at the end of a remote attempt")
        stored = self.stored_outcome(attempt_id)["observed"]
        self.assertEqual((MACHINE, UNCOMPARED), (stored["machine_id"], stored["not_compared"]), "without a baseline the harness, configuration and build are not compared")
        self.assertEqual({"catalog_digest", "harness_digest", "config_digest"}, set(stored["observed"]))
        self.assertTrue(all(len(value) == 64 for value in stored["observed"].values()), "digests only")

    def test_a_swapped_controller_server_does_not_change_a_remote_attempts_check(self) -> None:
        receipt = self.start()
        self.make_remote(receipt, MACHINE, self.manifest_identity(receipt["attempt_id"]))
        self.change_server()      # the controller's own server now differs from the Fleet; the machine's does not
        self.assertEqual("accepted", self.finish(receipt))
        self.assertEqual("MATCH", self.outcome(receipt["attempt_id"]))
        self.assertEqual([], self.seen_writer_free)

    def test_a_mismatch_holds_only_that_machines_endpoint(self) -> None:
        receipt = self.start()
        attempt_id = receipt["attempt_id"]
        self.make_remote(receipt, MACHINE, {**self.manifest_identity(attempt_id), "catalog_digest": "f" * 64})
        self.assertEqual("accepted", self.finish(receipt))
        self.assertEqual("CHANGED", self.outcome(attempt_id))
        self.assertEqual("unqualified_capability:" + hold.MODEL_CHANGED_DURING_WORK, self.trust(attempt_id))
        self.assertEqual([f"{ENDPOINT}@{MACHINE}"], self.hold_keys())
        self.assertIsNone(self.held(), "the plain endpoint is not held")
        self.assertEqual([("SET", "end_check", "MODEL_CHANGED_DURING_ATTEMPT")], self.hold_events())
        (event,) = self.events(end_check.CHANGED_EVENT)
        detail = json.loads(event["details_json"])
        self.assertEqual((ENDPOINT, MACHINE, ["catalog_digest"]), (detail["endpoint_id"], detail["machine_id"], detail["differs_in"]))
        self.assertNotIn("f" * 64, event["reason"], "the words name only the fields that differ, never an observed value")
        self.assertEqual({"catalog_digest", "config_digest", "harness_digest"}, set(detail["observed"]), "the record keeps digests only")
        self.assertEqual("REWORK", self.task_state())
        # this machine is refused, with words that say only it is affected; the local server and another machine are not
        refused = self.refuses(ENDPOINT, MACHINE)
        self.assertEqual((ENDPOINT, MACHINE, "MODEL_CHANGED_DURING_ATTEMPT"), (refused.endpoint_id, refused.machine_id, refused.reason_code))
        self.assertIn("the local server and other machines are not affected", str(refused))
        self.assertIsNone(self.refuses(ENDPOINT, OTHER))
        self.assertIsNone(self.refuses(ENDPOINT, "local"))
        self.assertIsNone(self.refuses(ENDPOINT, None))
        second = self.start("E")      # a real local dispatch still goes through
        self.assertEqual("E", second["task_id"])

    def test_a_plain_hold_still_covers_every_machine_and_the_local_path(self) -> None:
        with self.controller.db.transaction() as connection:
            hold.set_hold(connection, ENDPOINT, reason_code="PREPARING_CHANGE", source="person", actor="operator-one", at=STAMP)
        for machine in (MACHINE, OTHER, "local", None):
            with self.subTest(machine=machine):
                refused = self.refuses(ENDPOINT, machine)
                self.assertEqual(("PREPARING_CHANGE", None), (refused.reason_code, refused.machine_id))

    def test_a_remote_attempt_with_no_identity_is_unconfirmed_with_the_plain_words_and_holds_nothing(self) -> None:
        receipt, _ = self.run_remote(None)
        attempt_id = receipt["attempt_id"]
        self.assertEqual("UNCONFIRMED", self.outcome(attempt_id))
        self.assertEqual("unqualified_capability:" + hold.MODEL_IDENTITY_UNCONFIRMED, self.trust(attempt_id))
        self.assertEqual([], self.hold_keys())
        (event,) = self.events(end_check.UNCONFIRMED_EVENT)
        self.assertEqual(SAID, event["reason"])
        (decision,) = self.decisions()
        self.assertEqual(("UNAVAILABLE_INFERENCE_ENDPOINT", "DEFER"), (decision["failure_class"], decision["action"]))
        self.assertEqual([], self.seen_writer_free)

    def test_a_damaged_stored_identity_an_incomplete_one_and_an_unbound_one_are_unconfirmed(self) -> None:
        good = lambda world, attempt: world.manifest_identity(attempt)      # noqa: E731
        for label, identity, kwargs in (
                ("json null", "null", {}), ("wrong type", '{"served_model_id": 5}', {}), ("unknown field", '{"served_model_id":"m","extra":"x"}', {}),
                ("not an object", "[1]", {}), ("no catalog digest", lambda world, attempt: {"served_model_id": world.manifest_identity(attempt)["served_model_id"]}, {}),
                ("another dispatch", good, {"dispatch_id": "some-other-dispatch"}), ("job not finished", good, {"state": "ACCEPTED"})):
            with self.subTest(label=label):
                task = f"T-{label.replace(' ', '-')}"
                receipt = self.dispatch(task)
                self.make_remote(receipt, MACHINE, identity(self, receipt["attempt_id"]) if callable(identity) else identity, **kwargs)
                self.finish(receipt)
                self.assertEqual("UNCONFIRMED", self.outcome(receipt["attempt_id"]), label)
                self.assertEqual([], self.hold_keys(), label)
                self.assertEqual(SAID, self.events(end_check.UNCONFIRMED_EVENT)[-1]["reason"], label)

    def test_an_identity_that_says_it_could_not_read_a_source_is_unconfirmed_and_names_the_source(self) -> None:
        receipt, _ = self.run_remote(lambda world, attempt: {**world.manifest_identity(attempt), "could_not_read": ["harness"]})
        self.assertEqual("UNCONFIRMED", self.outcome(receipt["attempt_id"]))
        (event,) = self.events(end_check.UNCONFIRMED_EVENT)
        self.assertIn("could not read: harness", event["reason"])
        self.assertEqual([], self.hold_keys())

    def test_with_no_baseline_only_the_model_and_the_catalog_are_compared(self) -> None:
        receipt, _ = self.run_remote(lambda world, attempt: {**world.manifest_identity(attempt), "harness_digest": "1" * 64, "config_digest": "2" * 64, "build": "another-build"})
        self.assertEqual("MATCH", self.outcome(receipt["attempt_id"]))
        self.assertEqual(UNCOMPARED, self.stored_outcome(receipt["attempt_id"])["observed"]["not_compared"])
        second = self.start("E")
        self.make_remote(second, MACHINE, {**self.manifest_identity(second["attempt_id"]), "served_model_id": "another-model", "harness_digest": "1" * 64})
        self.finish(second)
        self.assertEqual("CHANGED", self.outcome(second["attempt_id"]))
        (event,) = self.events(end_check.CHANGED_EVENT)
        self.assertEqual(["served_model_id"], json.loads(event["details_json"])["differs_in"])

    def test_with_a_baseline_the_harness_configuration_and_build_are_compared_too(self) -> None:
        self.add_test_job(MACHINE, "mt-one", {"served_model_id": "m", "catalog_digest": "a" * 64, "harness_digest": "1" * 64, "config_digest": "2" * 64, "build": "build-one"})
        self.assertTrue(self.record(MACHINE, "mt-one"))
        receipt = self.start()
        same = {**self.manifest_identity(receipt["attempt_id"]), "harness_digest": "1" * 64, "config_digest": "2" * 64, "build": "build-one"}
        self.make_remote(receipt, MACHINE, same)
        self.finish(receipt)
        self.assertEqual("MATCH", self.outcome(receipt["attempt_id"]))
        self.assertEqual([], self.stored_outcome(receipt["attempt_id"])["observed"]["not_compared"])
        second = self.start("E")
        self.make_remote(second, MACHINE, {**same, "config_digest": "3" * 64, "build": "build-two"})
        self.finish(second)
        self.assertEqual("CHANGED", self.outcome(second["attempt_id"]))
        (event,) = self.events(end_check.CHANGED_EVENT)
        self.assertEqual(["config_digest", "build"], json.loads(event["details_json"])["differs_in"])
        self.assertEqual([f"{ENDPOINT}@{MACHINE}"], self.hold_keys())

    def test_a_name_too_long_to_hold_is_refused_in_plain_words_and_never_shortened(self) -> None:
        long_endpoint, long_machine = "e" * 70, "m" * 63
        with self.assertRaises(hold.MachineHoldKeyTooLong) as raised:
            hold.machine_hold_key(long_endpoint, long_machine)
        self.assertIn("too long together", str(raised.exception))
        self.assertEqual(f"{'e' * 64}@{'m' * 63}", hold.machine_hold_key("e" * 64, long_machine))      # exactly 128 characters fits
        with self.controller.db.transaction(immediate=False) as connection:
            with self.assertRaises(hold.MachineHoldKeyTooLong):
                hold.refuse_if_held(connection, long_endpoint, long_machine)      # dispatch refuses rather than send work no hold could ever stop
            checked = end_check._remote_end_check(connection, "attempt-x", long_machine, long_endpoint, "fleet", {"model": "m"})
        self.assertEqual((end_check.UNCONFIRMED, long_machine), (checked.outcome, checked.machine_id))
        self.assertIn("too long together", checked.words())
        self.assertEqual("", " ".join(self.hold_keys()))

    def test_the_local_end_check_is_unchanged(self) -> None:
        receipt = self.start()
        attempt_id = receipt["attempt_id"]
        self.change_server()
        self.assertEqual("accepted", self.finish(receipt))
        self.assertEqual("CHANGED", self.outcome(attempt_id))
        self.assertEqual([True], self.seen_writer_free, "a local attempt is observed once, outside any transaction")
        self.assertEqual(ENDPOINT, self.held()["endpoint_id"])
        self.assertEqual([ENDPOINT], self.hold_keys())
        observed = self.stored_outcome(attempt_id)["observed"]
        self.assertNotIn("machine_id", observed)
        self.assertNotIn("not_compared", observed)
        self.assertEqual([], self.controller.db.query("SELECT machine_id FROM capability_claims WHERE attempt_id=?", (attempt_id,)), "a plain local dispatch has no machine claim")


class BaselineTests(RemoteWorld):
    FIRST = {"served_model_id": "m", "catalog_digest": "a" * 64, "harness_digest": "1" * 64, "config_digest": "2" * 64, "build": "build-one"}

    def test_a_passed_test_records_the_baseline_with_one_event(self) -> None:
        self.add_test_job(MACHINE, "mt-one", self.FIRST)
        self.assertTrue(self.record(MACHINE, "mt-one"))
        (row,) = self.baselines()
        self.assertEqual((MACHINE, NAME, ENDPOINT, "mt-one", STAMP), (row["machine_id"], row["endpoint_name"], row["controller_endpoint_id"], row["job_id"], row["recorded_at"]))
        self.assertEqual(self.FIRST, {key: row[key] for key in remote_identity.BASELINE_FIELDS})
        self.assertEqual([("RECORDED", "mt-one", None)], self.baseline_events())
        self.assertFalse(self.record(MACHINE, "mt-one"), "recording the same job again changes nothing")
        self.assertEqual([("RECORDED", "mt-one", None)], self.baseline_events())

    def test_a_newer_passed_test_replaces_the_baseline_and_each_replacement_is_an_event(self) -> None:
        self.add_test_job(MACHINE, "mt-one", self.FIRST)
        self.add_test_job(MACHINE, "mt-two", {**self.FIRST, "config_digest": "9" * 64, "build": "build-two"})
        self.add_test_job(OTHER, "mt-other", self.FIRST)
        self.assertTrue(self.record(MACHINE, "mt-one"))
        self.assertTrue(self.record(OTHER, "mt-other"))
        self.assertTrue(self.record(MACHINE, "mt-two", "2026-11-06T11:00:00+00:00"))
        rows = {row["machine_id"]: row for row in self.baselines()}
        self.assertEqual(2, len(rows), "one row per machine and endpoint")
        self.assertEqual(("mt-two", "9" * 64, "build-two"), (rows[MACHINE]["job_id"], rows[MACHINE]["config_digest"], rows[MACHINE]["build"]))
        self.assertEqual("mt-other", rows[OTHER]["job_id"])
        self.assertEqual([("RECORDED", "mt-one", None), ("RECORDED", "mt-other", None), ("REPLACED", "mt-two", "mt-one")], self.baseline_events())
        with closing(sqlite3.connect(self.controller.settings.database)) as connection:
            for statement in ("DELETE FROM machine_endpoint_baselines", "UPDATE machine_endpoint_baseline_events SET build='x'", "DELETE FROM machine_endpoint_baseline_events",
                              "UPDATE machine_endpoint_baselines SET endpoint_name='other'", "UPDATE machine_endpoint_baselines SET build='x'"):
                with self.subTest(sql=statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)

    def test_a_test_with_no_usable_identity_records_nothing(self) -> None:
        self.add_test_job(MACHINE, "mt-none", None)
        self.add_test_job(MACHINE, "mt-partial", {"served_model_id": "m"})
        self.add_test_job(MACHINE, "mt-unreadable", {**self.FIRST, "could_not_read": ["catalog"]})
        for job in ("mt-none", "mt-partial", "mt-unreadable", "mt-missing"):
            with self.subTest(job=job):
                self.assertFalse(self.record(MACHINE, job))
        self.assertFalse(self.record(OTHER, "mt-none"), "another machine's job is not this machine's test")
        self.assertEqual(([], []), (self.baselines(), self.baseline_events()))

    def test_the_approval_of_a_machine_records_its_baseline_in_the_same_transaction(self) -> None:
        self.add_machine(MACHINE, approval={"trust_zone": "restricted", "repositories": [], "concurrency": 1, "network_zone": "private-lan", "approved_by": "admin", "approved_at": STAMP})
        self.add_test_job(MACHINE, "mt-one", self.FIRST)
        self.controller.complete_machine_approval(MACHINE, {"job_id": "mt-one", "passed": True, "checks": [{"name": "x", "ok": True, "detail": "x"}]})
        self.assertEqual("APPROVED", self.controller.db.query("SELECT state FROM machine_identities WHERE machine_id=?", (MACHINE,))[0][0])
        self.assertEqual([("RECORDED", "mt-one", None)], self.baseline_events())


class FinishTests(unittest.TestCase):
    """The controller keeps what the worker said about its server with the finish, and trusts none of it that does not fit."""

    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.db = Database(self.root / "c.db")
        self.db.migrate()
        self.service = WorkerService(self.db, SimpleNamespace(authority=None, now=lambda: datetime.now(UTC)), self.root / "runtime")
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO enrollment_codes(token_id,machine_id,secret_sha256,ca_fingerprint,state,created_at,created_by,expires_at,used_at) VALUES(?,?,?,?,'USED',?,?,?,?)",
                               ("tok001", MACHINE, "a" * 64, "b" * 64, STAMP, "admin", STAMP, STAMP))
            connection.execute("INSERT INTO machine_identities(machine_id,state,qualification,token_id,enrolled_at,state_changed_at,approval_json) VALUES(?,?,?,?,?,?,?)",
                               (MACHINE, "APPROVED", "PASSED", "tok001", STAMP, STAMP, "{}"))
        self.machine = {"machine_id": MACHINE}

    def accepted_job(self, job_id: str) -> dict:
        digest = "d" * 64
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO worker_jobs(job_id,kind,machine_id,state,endpoint_name,base_sha,packet_sha256,dispatch_id,runner_id,offered_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                               (job_id, "MACHINE_TEST", MACHINE, "ACCEPTED", NAME, "a" * 40, digest, job_id, f"runner-{job_id}", STAMP))
            connection.execute("INSERT INTO worker_job_artifacts(job_id,name,sha256,bytes,received_at) VALUES(?,?,?,?,?)", (job_id, "packet", digest, 2, STAMP))
        return {"dispatch_id": job_id, "source_runner_id": f"runner-{job_id}", "source_worktree_id": "wt", "packet_sha256": digest, "packet_bytes": 2, "base_sha": "a" * 40,
                "object_format": "sha1", "bundle_sha256": None, "bundle_bytes": None, "candidate_sha": None, "tree_sha": None}

    def stored(self, job_id: str) -> tuple[str, str | None]:
        state = self.db.query("SELECT state FROM worker_jobs WHERE job_id=?", (job_id,))[0]["state"]
        found = self.db.query("SELECT identity_json FROM worker_job_end_identities WHERE job_id=?", (job_id,))
        return state, (found[0]["identity_json"] if found else None)

    def test_a_valid_end_identity_is_stored_with_the_finish(self) -> None:
        body = self.accepted_job("job-valid")
        shown = {"served_model_id": "m", "catalog_digest": "a" * 64, "build": "b1"}
        self.assertTrue(self.service.finish(self.machine, "job-valid", {**body, "end_identity": shown})["finished"])
        self.assertEqual(("FINISHED", json.dumps(shown, sort_keys=True, separators=(",", ":"))), self.stored("job-valid"))

    def test_an_absent_or_malformed_end_identity_is_stored_as_absent_and_the_finish_still_counts(self) -> None:
        for label, shown in (("absent", None), ("wrong type", {"served_model_id": 5}), ("bad digest", {"catalog_digest": "xyz"}), ("unknown field", {"served_model_id": "m", "note": "x"}),
                             ("too long", {"served_model_id": "m" * 201}), ("not an object", ["a"]), ("text", "served")):
            with self.subTest(label=label):
                body = self.accepted_job(f"job-{label.replace(' ', '-')}")
                if shown is not None:
                    body["end_identity"] = shown
                self.assertTrue(self.service.finish(self.machine, body["dispatch_id"], body)["finished"])
                self.assertEqual(("FINISHED", None), self.stored(body["dispatch_id"]))

    def test_the_rest_of_the_body_is_still_validated_and_the_identity_is_set_once(self) -> None:
        body = self.accepted_job("job-rest")
        with self.assertRaises(ProtocolError):
            self.service.finish(self.machine, "job-rest", {**body, "packet_bytes": 0, "end_identity": {"served_model_id": "m"}})
        with self.assertRaises(ProtocolError):
            self.service.finish(self.machine, "job-rest", {**body, "surprise": 1})
        self.assertEqual(("ACCEPTED", None), self.stored("job-rest"))
        self.service.finish(self.machine, "job-rest", {**body, "end_identity": {"served_model_id": "m"}})
        with closing(sqlite3.connect(self.root / "c.db")) as connection:
            for statement in ("UPDATE worker_job_end_identities SET identity_json='{}'", "DELETE FROM worker_job_end_identities"):
                with self.subTest(sql=statement), self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)


class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "c.db"
        Database(self.path).migrate()

    def test_a_fresh_install_is_at_the_current_schema_and_passes_the_verifier(self) -> None:
        self.assertEqual(99,CURRENT_SCHEMA_VERSION)
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
            Database._verify_machine_endpoint_baselines_shape(connection)
            self.assertEqual([], list(connection.execute("PRAGMA foreign_key_check")))

    def test_an_upgrade_from_schema_82_adds_the_same_objects(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            fresh = {(row[0], row[1]): row[2] for row in connection.execute("SELECT type,name,sql FROM sqlite_master WHERE name LIKE '%baseline%' OR name LIKE 'worker_job_end_identities%'")}
            for name in ("worker_job_end_identities_no_update", "worker_job_end_identities_no_delete", "machine_endpoint_baselines_no_delete", "machine_endpoint_baselines_replace_only", "machine_endpoint_baseline_events_no_update",
                         "machine_endpoint_baseline_events_no_delete"):
                connection.execute(f"DROP TRIGGER {name}")
            connection.execute("DROP INDEX machine_endpoint_baseline_events_idx")
            connection.execute("DROP TABLE machine_endpoint_baseline_events")
            connection.execute("DROP TABLE machine_endpoint_baselines")
            connection.execute("DROP TABLE worker_job_end_identities")
            drop_schema84_objects(connection)      # (schema 84 is not under test here; the upgrade runs through it)
            connection.execute("PRAGMA user_version=82")
            connection.commit()
        Database(self.path).migrate()
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
            upgraded = {(row[0], row[1]): row[2] for row in connection.execute("SELECT type,name,sql FROM sqlite_master WHERE name LIKE '%baseline%' OR name LIKE 'worker_job_end_identities%'")}
            self.assertEqual(fresh, upgraded)
            self.assertTrue({"machine_endpoint_baselines", "machine_endpoint_baseline_events", "worker_job_end_identities"} <= {name for (_kind, name) in upgraded})
            Database._verify_machine_endpoint_baselines_shape(connection)

    def test_the_verifier_refuses_a_damaged_shape(self) -> None:
        fresh = Path(self.directory.name) / "fresh.db"
        fresh.write_bytes(self.path.read_bytes())
        for label, statements in (
                ("a trigger missing", ["DROP TRIGGER machine_endpoint_baseline_events_no_delete"]),
                ("the identity update trigger missing", ["DROP TRIGGER worker_job_end_identities_no_update"]),
                ("the identities table missing", ["DROP TABLE worker_job_end_identities"]),
                ("the replace-only trigger missing", ["DROP TRIGGER machine_endpoint_baselines_replace_only"]),
                ("the events table missing", ["DROP TRIGGER machine_endpoint_baseline_events_no_update", "DROP TRIGGER machine_endpoint_baseline_events_no_delete",
                                              "DROP INDEX machine_endpoint_baseline_events_idx", "DROP TABLE machine_endpoint_baseline_events"])):
            self.path.write_bytes(fresh.read_bytes())
            with self.subTest(label=label), closing(sqlite3.connect(self.path)) as connection:
                for statement in statements:
                    connection.execute(statement)
                with self.assertRaises(ConfigurationError):
                    Database._verify_machine_endpoint_baselines_shape(connection)


if __name__ == "__main__":
    unittest.main()
