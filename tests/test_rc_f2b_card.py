"""RC-F2b W3 (contract items 8 and 9): the Admin machine card lists the copies of shared folders on a machine, the project's directory list shows its copies by machine, an
administrator asks a machine to remove a held copy on the existing command channel (request, answer, expiry, a late answer, refusal while the job's processes are live), and writes
off a copy nobody confirmed.  Neutral names only.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from forgecommand import folder_snapshot
from forgecommand.service_restart import ServiceCommands
from forgecommand.worker import snapshots as worker_snapshots
from forgecommand.worker.snapshots import SnapshotRoot
from tests.test_px11_r8_retained_release import MACHINE, ReleaseWorld, setUpModule  # noqa: F401
from tests.test_rc_f1_folders_controller import DECISION, GRANT, PROJECT, STAMP, insert_project

HELD_JOB, LIVE_JOB = "job-held-1", "job-live-1"
HELD_DIGEST, LIVE_DIGEST = "b" * 64, "c" * 64
REMOVE, WRITE_OFF = "admin.machines.remove_folder_copy", "admin.machines.write_off_folder_copy"


def removal():
    from forgecommand import folder_copy_removal
    return folder_copy_removal


class CardWorld(ReleaseWorld):
    def setUp(self) -> None:
        super().setUp()
        self.approve()
        self.report()      # (the machine is heard from: the card calls it connected)
        with self.db.transaction() as connection:
            insert_project(connection, PROJECT)
            connection.execute("INSERT INTO decisions(decision_id,work_project_id,source,source_ref,blocks_json,prompt,allows_text,created_at) VALUES(?,?,?,?, '[]', 'p', 0, ?)",
                               (DECISION, PROJECT, "directory_access", f"{PROJECT}:a", STAMP))
            for event in ("PENDING", "ANSWERED", "APPLIED"):
                connection.execute("INSERT INTO decision_events(decision_id,state,choice,actor,created_at) VALUES(?,?,?,?,?)", (DECISION, event, "recommended" if event != "PENDING" else None, "alice", STAMP))
            connection.execute("INSERT INTO project_path_grants(grant_id,work_project_id,path,root,decision_id,granted_by,granted_at,name,remote_ok,remote_ok_by,remote_ok_at) "
                               "VALUES(?,?,?,?,?,?,?,?,1,'alice',?)", (GRANT, PROJECT, "/srv/shared/reference-data", "/srv/shared", DECISION, "alice", STAMP, "reference-data", STAMP))
            connection.execute("UPDATE machine_identities SET facts_json=? WHERE machine_id=?", (json.dumps({"snapshot_storage": "memory"}), MACHINE))
        self.send(LIVE_JOB, LIVE_DIGEST, 3, 11)
        self.send(HELD_JOB, HELD_DIGEST, 5, 2048)
        self.mark_unconfirmed(HELD_JOB, HELD_DIGEST)

    def key(self, job: str, digest: str) -> dict:
        return {"grant_id": GRANT, "job_id": job, "machine_id": MACHINE, "manifest_digest": digest}

    def send(self, job: str, digest: str, files: int, size: int) -> None:
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="controller", event_type=folder_snapshot.COPY_SENT, reason="a copy of a shared folder may now be on another machine", controller_version="v",
                          policy_version="p", details={**self.key(job, digest), "files": files, "bytes": size, "storage_expected": "memory", "state": "SENT"},
                          correlation={"machine_id": MACHINE, "dispatch_id": job, "outcome_class": "PENDING"})

    def mark_unconfirmed(self, job: str, digest: str) -> None:
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="controller", event_type=folder_snapshot.COPY_UNCONFIRMED, reason="no confirmation", controller_version="v", policy_version="p",
                          details={**self.key(job, digest), "state": "UNCONFIRMED"}, correlation={"machine_id": MACHINE, "dispatch_id": job, "outcome_class": "FAILED"})

    def card(self) -> dict:
        return self.overview("alex-phone")[1]["machines"]["machines"][0]

    def copies(self) -> dict:
        return {item["job_id"]: item for item in self.card()["folder_copies"]["copies"]}

    def ask(self, device: str = "alex-phone", job: str = HELD_JOB, digest: str = HELD_DIGEST) -> int:
        return self.must(device, REMOVE, MACHINE, {"job_id": job, "manifest_digest": digest, "reason": "the job is long over"})["result"]["command_id"]

    def sent(self, answer: dict) -> list[dict]:
        return [item for item in answer.get("commands", []) if item["command"] == removal().COMMAND]

    def audit_rows(self, event: str) -> list:
        return self.db.query("SELECT * FROM audit_events WHERE event_type=? ORDER BY audit_id", (event,))

    def answer_with(self, command_id: int, outcome: str, detail: str = "done") -> None:
        self.report(command_results=[{"command_id": command_id, "command": removal().COMMAND, "outcome": outcome, "detail": detail, "job_id": HELD_JOB}])


class CardAndListTests(CardWorld):
    def test_the_card_lists_a_live_and_a_held_copy_by_grant_name_with_storage(self) -> None:
        card = self.card()["folder_copies"]
        self.assertEqual("memory", card["snapshot_storage"])
        found = self.copies()
        self.assertEqual({"reference-data"}, {item["grant_name"] for item in found.values()})
        live, held = found[LIVE_JOB], found[HELD_JOB]
        self.assertEqual(("SENT", False, 3, 11, "memory"), (live["state"], live["held"], live["files"], live["bytes"], live["storage_expected"]))
        self.assertEqual(("UNCONFIRMED", True, 5, 2048), (held["state"], held["held"], held["files"], held["bytes"]))
        self.assertFalse(live["can_remove"])
        self.assertTrue(held["can_remove"])
        self.assertTrue(held["can_write_off"])

    def test_a_removed_copy_leaves_the_card(self) -> None:
        with self.db.transaction() as connection:
            self.assertTrue(folder_snapshot.record_tombstone(self.db, connection, MACHINE, LIVE_JOB, {"grant_id": GRANT, "manifest_digest": LIVE_DIGEST, "outcome": "removed", "storage": "memory", "at": 1}))
        self.assertEqual({HELD_JOB}, set(self.copies()))

    def test_the_project_directory_list_shows_its_copies_by_machine_and_state(self) -> None:
        status, _headers, listed = self.get(f"/api/v1/work-projects/{PROJECT}/grants", self.people["alex-phone"])
        self.assertEqual(200, status, listed)
        copies = listed["live"][0]["copies"]
        self.assertEqual({(MACHINE, "SENT"), (MACHINE, "UNCONFIRMED")}, {(item["machine"], item["state"]) for item in copies})
        self.assertEqual({"memory"}, {item["storage_expected"] for item in copies})


class RequestTests(CardWorld):
    def test_a_request_is_audited_sent_answered_and_the_card_shows_it(self) -> None:
        command_id = self.ask()
        self.assertGreaterEqual(command_id, removal().ID_BASE)
        rows = self.audit_rows(removal().REQUESTED)
        self.assertEqual(1, len(rows))
        body = json.loads(rows[0]["details_json"])
        self.assertEqual((HELD_JOB, HELD_DIGEST, GRANT, "the job is long over"), (body["job_id"], body["manifest_digest"], body["grant_id"], body["reason"]))
        sent = self.sent(self.report())
        self.assertEqual([(command_id, HELD_JOB, HELD_DIGEST)], [(item["command_id"], item["job_id"], item["manifest_digest"]) for item in sent])
        self.assertEqual("sent", self.copies()[HELD_JOB]["removal"]["state"])
        self.assertFalse(self.copies()[HELD_JOB]["can_remove"])
        self.answer_with(command_id, "released", "the copy was removed")
        self.assertEqual("removed", self.copies()[HELD_JOB]["removal"]["state"])
        self.assertEqual(1, len(self.audit_rows(removal().RESULT)))
        self.assertEqual([], self.sent(self.report()))
        self.answer_with(command_id, "released")
        self.assertEqual(1, len(self.audit_rows(removal().RESULT)), "a repeated answer writes nothing")
        self.assertEqual("UNCONFIRMED", self.copies()[HELD_JOB]["state"], "only the machine's tombstone closes the copy")

    def test_a_second_request_for_the_same_copy_is_refused_while_one_waits(self) -> None:
        self.ask()
        status, _body = self.change("alex-phone", REMOVE, MACHINE, {"job_id": HELD_JOB, "manifest_digest": HELD_DIGEST})
        self.assertNotEqual(200, status)
        self.assertEqual(1, len(self.audit_rows(removal().REQUESTED)))

    def test_a_copy_still_in_use_is_not_asked_for(self) -> None:
        status, _body = self.change("alex-phone", REMOVE, MACHINE, {"job_id": LIVE_JOB, "manifest_digest": LIVE_DIGEST})
        self.assertNotEqual(200, status)
        self.assertEqual([], self.audit_rows(removal().REQUESTED))

    def test_a_non_administrator_is_refused_and_nothing_is_written(self) -> None:
        status, _body = self.decide("team-phone", REMOVE, MACHINE, {"job_id": HELD_JOB, "manifest_digest": HELD_DIGEST})
        self.assertNotEqual(200, status)
        with self.assertRaises(removal().RemovalRefused):
            removal().FolderCopyRemovals(self.db).request(MACHINE, HELD_JOB, HELD_DIGEST, requested_by="someone", reason="", is_admin=False)
        self.assertEqual([], self.audit_rows(removal().REQUESTED))

    def test_a_request_with_no_answer_expires_once_and_a_late_answer_changes_nothing(self) -> None:
        command_id = self.ask()
        asked = datetime.fromisoformat(self.audit_rows(removal().REQUESTED)[0]["occurred_at"])
        later = ServiceCommands(self.db, clock=lambda: asked + timedelta(seconds=removal().VALID_SECONDS + 5))
        self.assertEqual([], later.pending_for(MACHINE))
        self.assertEqual([], later.pending_for(MACHINE))
        self.assertEqual(1, len(self.audit_rows(removal().EXPIRED)))
        card = removal().FolderCopyRemovals(self.db, clock=lambda: asked + timedelta(seconds=removal().VALID_SECONDS + 5)).recent(MACHINE)
        self.assertEqual("expired", card[0]["state"])
        later.accept_results(MACHINE, [{"command_id": command_id, "command": removal().COMMAND, "outcome": "released", "detail": "too late"}])
        self.assertEqual(1, len(self.audit_rows(removal().LATE)))
        self.assertEqual([], self.audit_rows(removal().RESULT))
        later.accept_results(MACHINE, [{"command_id": command_id, "command": removal().COMMAND, "outcome": "released", "detail": "too late"}])
        self.assertEqual(1, len(self.audit_rows(removal().LATE)), "once per outcome")
        again = removal().FolderCopyRemovals(self.db, clock=lambda: asked + timedelta(seconds=removal().VALID_SECONDS + 5))
        self.assertEqual("expired", again.recent(MACHINE)[0]["state"])
        again.request(MACHINE, HELD_JOB, HELD_DIGEST, requested_by="alex", reason="", is_admin=True)      # (the person may ask again)


class WriteOffTests(CardWorld):
    def test_write_off_needs_a_reason_and_records_who_and_why(self) -> None:
        status, _body = self.preview("alex-phone", WRITE_OFF, MACHINE, {"job_id": HELD_JOB, "manifest_digest": HELD_DIGEST})
        self.assertEqual(400, status)
        self.assertEqual("UNCONFIRMED", self.copies()[HELD_JOB]["state"])
        done = self.must("alex-phone", WRITE_OFF, MACHINE, {"job_id": HELD_JOB, "manifest_digest": HELD_DIGEST, "reason": "the machine was wiped"})
        self.assertEqual("written_off", done["result"]["state"])
        rows = self.audit_rows(folder_snapshot.COPY_WRITTEN_OFF)
        self.assertEqual(1, len(rows))
        self.assertIn("the machine was wiped", rows[0]["details_json"] + rows[0]["reason"])
        self.assertNotIn(HELD_JOB, self.copies(), "a written-off copy leaves the card's list")

    def test_a_copy_still_in_use_cannot_be_written_off(self) -> None:
        status, _body = self.change("alex-phone", WRITE_OFF, MACHINE, {"job_id": LIVE_JOB, "manifest_digest": LIVE_DIGEST, "reason": "no"})
        self.assertNotEqual(200, status)
        self.assertEqual([], self.audit_rows(folder_snapshot.COPY_WRITTEN_OFF))


class WorkerHalfTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = Path(tempfile.mkdtemp(prefix="f2b-card-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.temp, ignore_errors=True))
        self.root = SnapshotRoot(self.temp / "snapshots", storage="memory")
        self.root.ensure()
        self.root.record_placed(HELD_JOB, GRANT, HELD_DIGEST, 11)
        self.runner = SimpleNamespace(snapshot_roots=[self.root], ledger=object(), jobs={}, job_groups=None, config=SimpleNamespace(jobs_dir=str(self.temp / "jobs")))

    def run_remove(self, verdict: str, digest: str = HELD_DIGEST) -> tuple[str, str]:
        with mock.patch.object(worker_snapshots, "job_liveness", return_value=verdict):
            return worker_snapshots.remove_copy(self.runner, HELD_JOB, digest)

    def test_a_live_job_group_refuses_and_removes_nothing(self) -> None:
        outcome, detail = self.run_remove(worker_snapshots.ALIVE)
        self.assertEqual("refused", outcome)
        self.assertIn("still be running", detail)
        self.assertTrue(self.root.path(HELD_JOB).is_dir())
        self.assertEqual([], self.root.list_tombstones())

    def test_an_unreadable_group_refuses(self) -> None:
        self.assertEqual("refused", self.run_remove(worker_snapshots.UNKNOWN)[0])
        self.assertTrue(self.root.path(HELD_JOB).is_dir())

    def test_an_empty_group_removes_the_copy_and_writes_the_tombstone(self) -> None:
        self.assertEqual("released", self.run_remove(worker_snapshots.GONE)[0])
        self.assertFalse(self.root.path(HELD_JOB).exists())
        self.assertEqual([(HELD_JOB, GRANT, HELD_DIGEST, "removed")], [(item["job_id"], item["grant_id"], item["manifest_digest"], item["outcome"]) for item in self.root.list_tombstones()])

    def test_a_digest_the_worker_does_not_hold_refuses(self) -> None:
        self.assertEqual("refused", self.run_remove(worker_snapshots.GONE, "d" * 64)[0])
        self.assertTrue(self.root.path(HELD_JOB).is_dir())
        self.assertEqual("refused", worker_snapshots.remove_copy(self.runner, "../x", HELD_DIGEST)[0])


if __name__ == "__main__":
    unittest.main()
