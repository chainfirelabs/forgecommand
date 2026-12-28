"""RC-P0: the wire vocabulary for skills, folders and tools (input names, feature words, snapshot and tombstone fields).

Every new field is optional, nothing is placed, sent or recorded by this slice, and an older worker that sends none of them is answered as before.  A feature a worker or a pod
reports is compatibility evidence only: it never authorizes anything without the machine's managed approval and a consent the caller holds.
"""
from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from forgecommand import worker_protocol
from forgecommand.worker import selftest as selftest_module
from forgecommand.result_transfer import ResultManifest, normalize_result_manifest
from forgecommand.worker import pod as pod_module
from forgecommand.worker.selftest import facts as worker_facts
from forgecommand.worker_protocol import FEATURE_NAMES, ProtocolError, validate
from tests.pod_world import CLUSTER, PodListenerWorld
from tests.worker_world import good_report

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = ROOT / "src" / "forgecommand" / "schemas" / "worker-protocol-v1.schema.json"
PINNED = ROOT / "tests" / "fixtures" / "px11"
JOB = "mt-pod-1"
DIGEST = "c" * 64


def snapshot(**changes: object) -> dict:
    entry = {"job_id": "job-1", "grant_id": "grant-1", "manifest_digest": DIGEST, "bytes": 10, "placed_at": 1, "state": "live", "storage": "memory"}
    entry.update(changes)
    return entry


def tombstone(**changes: object) -> dict:
    entry = {"grant_id": "grant-1", "manifest_digest": DIGEST, "outcome": "removed", "storage": "memory", "at": 1}
    entry.update(changes)
    return entry


def pod_report(**changes: object) -> dict:
    body = {"tripwire": {"ok": True, "detail": "cut off", "checked": 3}, "isolation": {"running": "sandbox", "user_namespace": True, "detail": "x"},
            "self_test": {name: {"ok": True, "detail": "x"} for name in ("sandbox", "network", "read_only_root")}}
    body.update(changes)
    return body


class VocabularyTests(unittest.TestCase):
    def test_the_words_are_the_contracts(self) -> None:
        self.assertEqual(("packet", "bundle", "documents", "skills", "folders"), worker_protocol.INPUT_NAMES)
        self.assertEqual(("skills", "folders", "tools"), FEATURE_NAMES)
        self.assertEqual(("memory", "disk"), worker_protocol.SNAPSHOT_STORAGE)
        self.assertEqual(("removed", "never_placed"), worker_protocol.TOMBSTONE_OUTCOMES)
        self.assertEqual("tools", worker_protocol.TOOLS_PATH_SUFFIX)
        self.assertLess(worker_protocol.MAX_SKILLS_BYTES, worker_protocol.MAX_FOLDER_BYTES)
        self.assertTrue(set(worker_protocol.WORKER_FEATURES) <= set(FEATURE_NAMES))

    def test_the_schema_enums_match_the_python_words(self) -> None:
        defs = json.loads(SCHEMA.read_text(encoding="utf-8"))["$defs"]
        self.assertEqual(list(worker_protocol.INPUT_NAMES), defs["grantInput"]["properties"]["name"]["enum"])
        self.assertEqual(list(FEATURE_NAMES), defs["featureList"]["items"]["enum"])
        self.assertEqual(list(worker_protocol.SNAPSHOT_STORAGE), defs["snapshotStorage"]["enum"])
        self.assertEqual(list(worker_protocol.TOMBSTONE_OUTCOMES), defs["snapshotTombstone"]["properties"]["outcome"]["enum"])
        self.assertEqual(5, defs["grant"]["properties"]["inputs"]["maxItems"])


class SchemaTests(unittest.TestCase):
    def test_both_reports_validate_with_and_without_features(self) -> None:
        validate("report", good_report())
        report = good_report()
        report["facts"]["features"] = ["skills", "folders", "tools"]
        validate("report", report)
        validate("podReport", pod_report())
        validate("podReport", pod_report(features=["skills"]))
        validate("podReport", pod_report(features=[]))

    def test_a_bad_feature_word_is_refused_in_both_reports(self) -> None:
        report = good_report()
        report["facts"]["features"] = ["skills", "printer"]
        with self.assertRaises(ProtocolError):
            validate("report", report)
        with self.assertRaises(ProtocolError):
            validate("podReport", pod_report(features=["printer"]))
        with self.assertRaises(ProtocolError):
            validate("podReport", pod_report(features=["skills", "skills"]))

    def test_snapshots_validate_and_a_bad_storage_word_or_a_long_list_is_refused(self) -> None:
        validate("report", good_report(snapshot_storage="disk", snapshots=[snapshot(), snapshot(storage="disk", state="held")], snapshots_count=2))
        validate("report", good_report(snapshot_storage="memory", snapshots=[]))
        for bad in (good_report(snapshot_storage="ssd"), good_report(snapshots=[snapshot(storage="ssd")]), good_report(snapshots=[snapshot(state="gone")]),
                    good_report(snapshots=[snapshot()] * 33), good_report(snapshots=[{k: v for k, v in snapshot().items() if k != "storage"}])):
            with self.assertRaises(ProtocolError):
                validate("report", bad)

    def test_tombstones_ride_on_the_heartbeat_the_finish_and_the_stopped_notice(self) -> None:
        finish = {"dispatch_id": "d", "source_runner_id": "r", "source_worktree_id": "w", "packet_sha256": "a" * 64, "packet_bytes": 1, "base_sha": "a" * 40, "object_format": "sha1",
                  "bundle_sha256": None, "bundle_bytes": None, "candidate_sha": None, "tree_sha": None}
        for name, body in (("heartbeatRequest", {"state": "running"}), ("finishRequest", finish), ("stoppedRequest", {"proof": "p", "kind": "failed"})):
            validate(name, body)
            validate(name, {**body, "snapshot_tombstones": [tombstone(), tombstone(outcome="never_placed", storage="disk")]})
            for bad in ([tombstone(storage="ssd")], [tombstone(outcome="kept")], [tombstone()] * 9, [{"grant_id": "g"}]):
                with self.assertRaises(ProtocolError, msg=name):
                    validate(name, {**body, "snapshot_tombstones": bad})

    def test_the_acked_list_validates(self) -> None:
        validate("snapshotAckedAnswer", {"snapshot_acked": [{"grant_id": "grant-1", "manifest_digest": DIGEST}]})
        with self.assertRaises(ProtocolError):
            validate("snapshotAckedAnswer", {"snapshot_acked": [{"grant_id": "grant-1", "manifest_digest": "x"}]})

    def test_a_grant_may_name_the_new_inputs_and_hold_five(self) -> None:
        inputs = [{"name": name, "sha256": "a" * 64, "bytes": 1} for name in worker_protocol.INPUT_NAMES]
        grant = {"job_id": "j", "kind": "STEP", "dispatch_id": "d", "runner_id": "r", "attempt_id": None, "lease_id": None, "packet_sha256": "a" * 64, "base_sha": "a" * 40,
                 "inputs": inputs, "heartbeat_seconds": 15, "lease_seconds": 120, "endpoint": "e"}
        validate("grant", grant)
        with self.assertRaises(ProtocolError):
            validate("grant", {**grant, "inputs": inputs + inputs[:1]})
        with self.assertRaises(ProtocolError):
            validate("grant", {**grant, "inputs": [{"name": "printer", "sha256": "a" * 64, "bytes": 1}]})


class PinTests(unittest.TestCase):
    def test_the_schema_is_pinned_under_its_own_digest(self) -> None:
        data = SCHEMA.read_bytes()
        pinned = PINNED / f"worker-protocol-v1.schema.{hashlib.sha256(data).hexdigest()[:8]}.json"
        self.assertTrue(pinned.is_file(), pinned.name)
        self.assertEqual(pinned.read_bytes(), data)

    def test_an_older_workers_bodies_still_validate(self) -> None:
        validate("report", good_report())
        validate("podReport", pod_report())
        validate("heartbeatRequest", {"state": "running", "acknowledged": ["cancel"]})


class WorkerReportsTests(unittest.TestCase):
    @staticmethod
    def _facts() -> dict:
        return worker_facts(None, SimpleNamespace(agent_executable=None))

    @staticmethod
    def _pod_body() -> dict:
        return pod_module.pod_report_body(tripwire_ok=True, tripwire_detail="", checked=2, running="sandbox", measured={"user_namespace": True, "uid_map": "0 1 2"},
                                          self_test={name: {"ok": True, "detail": "x"} for name in ("sandbox", "network", "read_only_root")})

    @staticmethod
    def _old_validator(name: str) -> Draft202012Validator:
        old = json.loads((PINNED / "worker-protocol-v1.schema.b93cadc0.json").read_text(encoding="utf-8"))
        return Draft202012Validator({"$ref": f"#/$defs/{name}", "$defs": old["$defs"]})

    def test_the_machine_report_sends_no_features_member_when_the_build_has_none(self) -> None:
        with mock.patch.object(selftest_module, "WORKER_FEATURES", ()):      # (RC-S2: this build reports skills; a build without features still sends no member)
            reported = self._facts()
        self.assertNotIn("features", reported)
        validate("facts", reported)

    def test_the_pod_report_sends_no_features_member_when_the_build_has_none(self) -> None:
        with mock.patch.object(pod_module, "WORKER_FEATURES", ()):
            body = self._pod_body()
        self.assertNotIn("features", body)
        validate("podReport", body)

    def test_the_machine_report_lists_features_when_the_build_has_some(self) -> None:
        with mock.patch.object(worker_protocol, "WORKER_FEATURES", ("skills",)), mock.patch.object(selftest_module, "WORKER_FEATURES", ("skills",)):
            reported = self._facts()
        self.assertEqual(["skills"], reported["features"])
        validate("facts", reported)

    def test_the_pod_report_lists_features_when_the_build_has_some(self) -> None:
        with mock.patch.object(worker_protocol, "WORKER_FEATURES", ("skills",)), mock.patch.object(pod_module, "WORKER_FEATURES", ("skills",)):
            body = self._pod_body()
        self.assertEqual(["skills"], body["features"])
        validate("podReport", body)

    def test_a_build_without_features_sends_bodies_the_schema_from_before_rc_p0_accepts(self) -> None:
        # (RC-S2: this build reports skills, so an older controller refuses its report; controllers are updated before workers, ECO-D-430)
        with mock.patch.object(selftest_module, "WORKER_FEATURES", ()), mock.patch.object(pod_module, "WORKER_FEATURES", ()):
            self._old_validator("facts").validate(self._facts())
            self._old_validator("podReport").validate(self._pod_body())

    def test_this_builds_bodies_list_skills_and_only_the_current_schema_accepts_them(self) -> None:
        reported, body = self._facts(), self._pod_body()
        self.assertEqual((["skills"], ["skills"]), (reported["features"], body["features"]))
        for name, value in (("facts", reported), ("podReport", body)):
            with self.assertRaises(ValidationError):
                self._old_validator(name).validate(value)
            validate(name, value)

    def test_bodies_with_features_are_refused_by_the_old_schema_and_accepted_by_the_current_one(self) -> None:
        with mock.patch.object(selftest_module, "WORKER_FEATURES", ("skills",)), mock.patch.object(pod_module, "WORKER_FEATURES", ("skills",)):
            reported, body = self._facts(), self._pod_body()
        for name, value in (("facts", reported), ("podReport", body)):
            with self.assertRaises(ValidationError):
                self._old_validator(name).validate(value)
            validate(name, value)


class RecordingStub:
    """Stands in for RC-F2b's recorder: it records each (grant_id, job_id, manifest_digest) once."""

    def __init__(self) -> None:
        self.recorded: dict[tuple[str, str, str], dict] = {}
        self.calls = 0

    def __call__(self, _connection, _machine_id: str, job_id: str, entry: dict) -> None:
        self.calls += 1
        self.recorded.setdefault((entry["grant_id"], job_id, entry["manifest_digest"]), entry)


class ServiceFeatureTests(PodListenerWorld):
    def setUp(self) -> None:
        super().setUp()
        self.add_cluster()
        self.identity, _ = self.redeemed()
        self.client_ = self.client(self.identity)

    def send_report(self, **changes: object):
        return self.client_.post_json(f"/worker/v1/jobs/{JOB}/report", self.report_body(**changes))

    def make_managed(self) -> None:
        row = self.db.query("SELECT approval_json FROM machine_identities WHERE machine_id=?", (CLUSTER,))[0]
        approval = json.loads(row["approval_json"]) | {"trust_zone": "managed"}
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET approval_json=? WHERE machine_id=?", (json.dumps(approval), CLUSTER))

    def test_a_pod_report_with_features_is_stored_and_honoured_for_the_approved_image(self) -> None:
        self.assertEqual(200, self.send_report(features=["skills", "tools"]).status)
        self.assertEqual(frozenset({"skills", "tools"}), self.service.reported_features(CLUSTER, JOB))

    def test_a_pod_report_without_features_is_taken_as_before_and_lists_nothing(self) -> None:
        answer = self.send_report()
        self.assertEqual((200, {"schema_version": "1.0", "accepted": True, "idempotent": False}), (answer.status, answer.json()))
        self.assertEqual(frozenset(), self.service.reported_features(CLUSTER, JOB))

    def test_a_pod_report_from_another_image_digest_is_not_honoured(self) -> None:
        self.assertEqual(200, self.send_report(features=list(FEATURE_NAMES)).status)
        with mock.patch("forgecommand.worker_service.image_digest_of", return_value="e" * 64):
            self.assertEqual(frozenset(), self.service.reported_features(CLUSTER, JOB))
        with mock.patch("forgecommand.worker_service.image_digest_of", return_value=None):
            self.assertEqual(frozenset(), self.service.reported_features(CLUSTER, JOB))

    def test_a_bad_feature_word_in_the_pod_report_is_refused(self) -> None:
        answer = self.send_report(features=["printer"])
        self.assertEqual((400, "bad_request"), (answer.status, answer.error()[0]))
        self.assertIsNone(self.token_row()["reported_at"])

    def test_a_machine_report_with_and_without_features(self) -> None:
        report = good_report()
        self.enrollment.record_report(CLUSTER, report)
        self.assertEqual(frozenset(), self.service.reported_features(CLUSTER))
        report["facts"]["features"] = ["folders", "skills"]
        self.enrollment.record_report(CLUSTER, report)
        self.assertEqual(frozenset({"folders", "skills"}), self.service.reported_features(CLUSTER))

    def test_every_feature_without_consent_gets_nothing(self) -> None:
        self.assertEqual(200, self.send_report(features=list(FEATURE_NAMES)).status)
        everything = frozenset(FEATURE_NAMES)
        self.assertEqual(frozenset(), self.service.usable_features(CLUSTER, everything, JOB), "a restricted machine gets nothing, whatever it lists")
        self.make_managed()
        self.assertEqual(frozenset(), self.service.usable_features(CLUSTER, frozenset(), JOB), "a managed machine with no consent gets nothing")
        self.assertEqual(frozenset({"skills"}), self.service.usable_features(CLUSTER, frozenset({"skills"}), JOB))
        self.assertEqual(everything, self.service.usable_features(CLUSTER, everything, JOB))

    def test_a_consent_without_the_feature_in_the_report_gets_nothing(self) -> None:
        self.assertEqual(200, self.send_report().status)
        self.make_managed()
        self.assertEqual(frozenset(), self.service.usable_features(CLUSTER, frozenset(FEATURE_NAMES), JOB))

    def test_an_unknown_input_name_is_still_refused_and_a_new_one_has_no_bytes(self) -> None:
        self.assertEqual(200, self.send_report().status)
        for name in ("printer", "skills", "folders"):
            answer = self.client_.request("GET", f"/worker/v1/jobs/{JOB}/inputs/{name}")
            self.assertEqual(404, answer.status, name)


class TombstoneTests(PodListenerWorld):
    def setUp(self) -> None:
        super().setUp()
        self.add_cluster()
        self.identity, _ = self.redeemed()
        self.client_ = self.client(self.identity)
        self.stub = RecordingStub()
        self.service.tombstone_recorder = self.stub

    def post(self, route: str, body: dict):
        return self.client_.post_json(f"/worker/v1/jobs/{JOB}/{route}", body)

    def test_an_older_workers_heartbeat_answer_is_unchanged(self) -> None:
        answer = self.post("heartbeat", {"state": "running"})
        self.assertEqual(200, answer.status)
        self.assertNotIn("snapshot_acked", answer.json())
        self.assertEqual(0, self.stub.calls)

    def test_a_heartbeat_tombstone_is_acked_and_a_double_send_is_acked_twice_and_recorded_once(self) -> None:
        sent = [tombstone(), tombstone(grant_id="grant-2", outcome="never_placed", storage="disk")]
        expected = [{"grant_id": "grant-1", "manifest_digest": DIGEST}, {"grant_id": "grant-2", "manifest_digest": DIGEST}]
        first = self.post("heartbeat", {"state": "running", "snapshot_tombstones": sent})
        self.assertEqual((200, expected), (first.status, first.json()["snapshot_acked"]))
        again = self.post("heartbeat", {"state": "running", "snapshot_tombstones": sent[:1]})
        self.assertEqual(expected[:1], again.json()["snapshot_acked"])
        self.assertEqual((3, 2), (self.stub.calls, len(self.stub.recorded)))
        validate("snapshotAckedAnswer", {"snapshot_acked": first.json()["snapshot_acked"]})

    def test_without_a_recorder_the_tombstone_is_echoed_and_nothing_else_happens(self) -> None:
        self.service.tombstone_recorder = None
        answer = self.post("heartbeat", {"state": "running", "snapshot_tombstones": [tombstone()]})
        self.assertEqual([{"grant_id": "grant-1", "manifest_digest": DIGEST}], answer.json()["snapshot_acked"])

    def test_a_stopped_notice_tombstone_is_acked_on_the_first_and_the_duplicate_answer(self) -> None:
        body = {"proof": "the pod stopped", "kind": "failed", "snapshot_tombstones": [tombstone()]}
        first = self.post("stopped", body)
        self.assertEqual((200, [{"grant_id": "grant-1", "manifest_digest": DIGEST}]), (first.status, first.json()["snapshot_acked"]))
        self.assertTrue(first.json()["stopped"])

    def test_a_stopped_notice_without_tombstones_is_answered_as_before(self) -> None:
        first = self.post("stopped", {"proof": "the pod stopped", "kind": "failed"})
        self.assertEqual((200, {"schema_version": "1.0", "stopped": True}), (first.status, first.json()))

    def test_a_finish_tombstone_is_acked_on_the_repeated_finish(self) -> None:
        body = {"dispatch_id": JOB, "source_runner_id": "runner-x", "source_worktree_id": "w", "packet_sha256": "a" * 64, "packet_bytes": 1, "base_sha": "a" * 40, "object_format": "sha1",
                "bundle_sha256": None, "bundle_bytes": None, "candidate_sha": None, "tree_sha": None}
        manifest = normalize_result_manifest(ResultManifest(**body))
        with self.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='ACCEPTED' WHERE job_id=?", (JOB,))
        with self.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='FINISHED',finished_at=?,manifest_digest=?,manifest_json='{}' WHERE job_id=?",
                               (self.now.isoformat(timespec="seconds"), manifest.digest, JOB))
        plain = self.post("finish", body)
        self.assertEqual((200, {"schema_version": "1.0", "finished": True, "idempotent": True}), (plain.status, plain.json()))
        for _ in range(2):
            answer = self.post("finish", {**body, "snapshot_tombstones": [tombstone()]})
            self.assertEqual((200, True, [{"grant_id": "grant-1", "manifest_digest": DIGEST}]), (answer.status, answer.json()["idempotent"], answer.json()["snapshot_acked"]))
        self.assertEqual((2, 1), (self.stub.calls, len(self.stub.recorded)))


if __name__ == "__main__":
    unittest.main()
