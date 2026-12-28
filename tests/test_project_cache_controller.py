"""FC-PX-11 W2a: the controller side of the worker project cache (contract r3c): migration 094, selection, the versioned capability, H1 (TLS only), inputs/full and its idempotency.

Real Git and a real filesystem; no mock of Git.  The service is called directly with the machine dictionary the controller's authentication builds (``transport`` comes from the session, never
from a request), so an SSH session is the same machine with ``transport`` set to ``ssh``.  Contract tests covered: 26 (controller side), 27i (a), (c), (e), and selection (tests 1-4).
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace

from forgecommand.database import MIGRATION_DIGESTS, MIGRATION_STEPS, Database
from forgecommand.project_cache import ProjectCache, bundle_prerequisites, cache_epoch, cache_key
from forgecommand.pull_adapter import PullAdapter, file_sha256
from forgecommand.worker_protocol import ProtocolError, validate
from forgecommand.worker_service import WorkerRefusal, WorkerService
from tests.schema_downgrade import drop_schema92_objects
from tests.test_worker_machines_migration import insert_code, insert_identity
from tests.worker_world import AuthorityWorld, good_report

REPO = "acme/app"
MACHINE = "example-machine"
ENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.test", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.test", "GIT_CONFIG_GLOBAL": "/dev/null"}
SCRIPT = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "migrations" / "094_project_cache.sql"


class RealGit:
    """The controller's hardened runner, as far as the adapter uses it, over the real git program."""

    def _run_hardened(self, checkout: Path, *args: str, check: bool = True, timeout: int = 60) -> subprocess.CompletedProcess:
        return subprocess.run(["git", "-C", str(checkout), *args], capture_output=True, env=ENV, timeout=timeout, check=check)

    def is_ancestor(self, repo: Path, ancestor: str, descendant: str) -> bool:
        return self._run_hardened(repo, "merge-base", "--is-ancestor", ancestor, descendant, check=False).returncode == 0


def git(path: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(path), *args], capture_output=True, env=ENV, check=True).stdout.decode().strip()


class MigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"

    def test_the_script_is_pinned_atomic_and_verified(self) -> None:
        import hashlib
        self.assertEqual(hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), MIGRATION_DIGESTS[94])
        self.assertTrue(MIGRATION_STEPS[94].atomic)
        self.assertEqual(("_verify_project_cache_shape",), MIGRATION_STEPS[94].verifiers)
        self.assertTrue(SCRIPT.read_text(encoding="utf-8").rstrip().endswith("PRAGMA user_version=94;"))

    def test_an_upgrade_gives_every_existing_machine_a_fresh_unique_epoch_and_keeps_its_rows(self) -> None:
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            drop_schema92_objects(connection)
            connection.execute("PRAGMA user_version=91")
            for index in range(3):
                insert_code(connection, token=f"tok00{index}", machine=f"machine-{index}")
                insert_identity(connection, machine=f"machine-{index}", token=f"tok00{index}")
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            rows = connection.execute("SELECT machine_id,enrollment_uuid,authority_epoch FROM machine_identities ORDER BY machine_id").fetchall()
            self.assertEqual(3, len(rows))
            self.assertEqual(3, len({row[1] for row in rows}))
            self.assertTrue(all(len(row[1]) == 32 and row[2] == 0 for row in rows))
            self.assertEqual(99,connection.execute("PRAGMA user_version").fetchone()[0])
            columns = {row[1] for row in connection.execute("PRAGMA table_info(worker_job_inputs)")}
            self.assertLessEqual({"prerequisites_json", "input_generation"}, columns)

    def test_a_new_identity_always_gets_an_epoch_that_is_never_changed_and_the_authority_epoch_only_rises(self) -> None:
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            insert_code(connection)
            insert_identity(connection)
            first = connection.execute("SELECT enrollment_uuid FROM machine_identities").fetchone()[0]
            self.assertEqual(32, len(first))      # (the insert trigger is the backstop for a path that names none)
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("UPDATE machine_identities SET enrollment_uuid=?", ("0" * 32,))
            connection.execute("UPDATE machine_identities SET authority_epoch=authority_epoch+1")
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("UPDATE machine_identities SET authority_epoch=0")
            insert_code(connection, token="def456", machine="other-machine")
            with self.assertRaises(sqlite3.IntegrityError):      # (an epoch is never reused)
                insert_identity(connection, machine="other-machine", token="def456", enrollment_uuid=first)

    def test_the_input_update_trigger_allows_only_the_one_replacement_and_the_events_are_append_only(self) -> None:
        Database(self.path).migrate()
        with sqlite3.connect(self.path) as connection:
            insert_code(connection)
            insert_identity(connection)
            connection.execute("UPDATE machine_identities SET approval_json='{}',qualification='PASSED',state='APPROVED'")
            connection.execute("INSERT INTO worker_jobs(job_id,kind,machine_id,task_id,attempt_id,lease_id,dispatch_id,runner_id,state,endpoint_name,base_sha,packet_sha256,documents_delivered,offered_at) "
                               "VALUES('j','STEP','example-machine','t','a','l','j','r','GRANTED','e',?,?,0,'t')", ("a" * 40, "b" * 64))      # (foreign keys are off: the scheduler's rows are tested elsewhere)
            connection.execute("INSERT INTO worker_job_inputs(job_id,name,sha256,bytes) VALUES('j','bundle',?,5)", ("c" * 64,))
            self.assertEqual((1, "[]"), connection.execute("SELECT input_generation,prerequisites_json FROM worker_job_inputs").fetchone())
            for statement in ("UPDATE worker_job_inputs SET bytes=9", "UPDATE worker_job_inputs SET input_generation=2,name='packet'", "UPDATE worker_job_inputs SET input_generation=3",
                              "DELETE FROM worker_job_inputs"):
                with self.assertRaises(sqlite3.DatabaseError, msg=statement):
                    connection.execute(statement)
            connection.execute("UPDATE worker_job_inputs SET input_generation=2,sha256=?,bytes=7", ("d" * 64,))
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("UPDATE worker_job_inputs SET input_generation=1")
            connection.execute("INSERT INTO worker_job_input_events(job_id,from_generation,to_generation,old_sha256,old_bytes,new_sha256,new_bytes,prerequisites_json,rebase_request_id,at) "
                               "VALUES('j',1,2,?,5,?,7,'[]',?,'t')", ("c" * 64, "d" * 64, "e" * 32))
            for statement in ("UPDATE worker_job_input_events SET at='u'", "DELETE FROM worker_job_input_events"):
                with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                    connection.execute(statement)
            with self.assertRaises(sqlite3.IntegrityError):      # (one replacement for a job)
                connection.execute("INSERT INTO worker_job_input_events(job_id,from_generation,to_generation,old_sha256,old_bytes,new_sha256,new_bytes,prerequisites_json,at) "
                                   "VALUES('j',1,2,?,5,?,7,'[]','t')", ("c" * 64, "d" * 64))


class CacheWorld(AuthorityWorld):
    """A controller with one TLS-enrolled machine, a real repository with history c1 -> c2 -> c3 and an unrelated commit, and the cache wired the way ``serve`` wires it."""

    def setUp(self) -> None:
        super().setUp()
        self.enroll()
        with self.db.transaction() as connection:      # (approved directly: the approval flow itself is tested elsewhere)
            connection.execute("UPDATE machine_identities SET approval_json=?,qualification='PASSED',state='APPROVED' WHERE machine_id=?",
                               (json.dumps({"trust_zone": "restricted", "repositories": [REPO], "concurrency": 2, "network_zone": "private-lan", "approved_by": "admin", "approved_at": "t"}), MACHINE))
        self.runtime = self.state / "runtime"
        self.runtime.mkdir()
        self.repo = Path(self.temp.name) / "repo"
        self.repo.mkdir()
        git(self.repo, "init", "-q", "-b", "main")
        self.commits = []
        for index in range(3):
            (self.repo / f"file{index}.txt").write_text(f"content {index}\n" * 200)
            git(self.repo, "add", "-A")
            git(self.repo, "commit", "-q", "-m", f"c{index + 1}")
            self.commits.append(git(self.repo, "rev-parse", "HEAD"))
        git(self.repo, "checkout", "-q", "--orphan", "other")
        (self.repo / "other.txt").write_text("unrelated\n")
        git(self.repo, "add", "other.txt")
        git(self.repo, "commit", "-q", "-m", "unrelated")
        self.unrelated = git(self.repo, "rev-parse", "HEAD")
        self.cache = ProjectCache(self.db, self.runtime, authority_fingerprint=self.authority.fingerprint, clock=lambda: self.now)
        self.adapter = PullAdapter(self.db, self.runtime, git=RealGit(), registry=SimpleNamespace(get=lambda repository_id: SimpleNamespace(local_checkout=str(self.repo))),
                                   clock=lambda: self.now, project_cache=self.cache)
        self.service = WorkerService(self.db, self.enrollment, self.runtime, clock=lambda: self.now, project_cache=self.cache)
        sha = self.db.query("SELECT cert_sha256 FROM machine_certificates WHERE machine_id=?", (MACHINE,))[0][0]
        self.tls = self.enrollment.authenticate(sha)
        self.ssh = {**self.tls, "transport": "ssh"}      # (the same machine as an SSH or stdio session judges it)
        self.jobs = 0

    # ---- helpers
    def epoch(self) -> str:
        return self.cache.epoch_of(MACHINE)

    def inventory(self, bases: list[str], *, key: str | None = None, epoch: str | None = None, repository: str = REPO) -> dict:
        epoch = epoch or self.epoch()
        key = key or cache_key(self.authority.fingerprint(), MACHINE, epoch, repository, "sha1")
        return {"version": 1, "workspace_mode": "full", "projects": [{"cache_key": key, "repository_id": repository, "object_format": "sha1", "cache_epoch": epoch, "bases": bases}]}

    def report(self, machine: dict, inventory: dict | None) -> dict:
        body = good_report()
        if inventory is not None:
            body["project_cache"] = inventory
        return self.service.report(machine, body)

    def stage(self, base: str, *, machine: str = MACHINE) -> str:
        """Stage and record one job exactly as ``prepare_inputs`` and ``launch`` do, for a base commit; returns the job id."""
        self.jobs += 1
        job_id = f"job-{self.jobs}"
        staged = self.adapter.prepare_inputs(machine, packet={"dispatch_id": job_id, "repository_id": REPO, "base_sha": base}, capability={"machine_endpoint": "local-model"})
        # (the attempt, task and lease a STEP job names are the scheduler's records, tested elsewhere: this row is written with foreign keys off, through the adapter's own create_job)
        raw = sqlite3.connect(self.db.path)
        raw.execute("PRAGMA foreign_keys=OFF")
        try:
            self.adapter.create_job(raw, job_id=job_id, kind="STEP", machine_id=machine, dispatch_id=job_id, runner_id=f"runner-{job_id}", endpoint_name="local-model", base_sha=base,
                                    packet_sha256=next(item["sha256"] for item in staged["inputs"] if item["name"] == "packet"), inputs=staged["inputs"], documents_delivered=False,
                                    task_id=f"task-{job_id}", attempt_id=f"attempt-{job_id}", lease_id=f"lease-{job_id}")
            raw.commit()
        finally:
            raw.close()
        return job_id

    def prerequisites(self, job_id: str) -> list[str]:
        return json.loads(self.db.query("SELECT prerequisites_json FROM worker_job_inputs WHERE job_id=? AND name='bundle'", (job_id,))[0][0])

    def ship_and_report(self, base: str) -> None:
        """A first job on the machine: staged full, granted, accepted over TLS, and the machine then reports it holds the base."""
        self.report(self.tls, self.inventory([]))
        job_id = self.stage(base)
        grant = self.service.offer(self.tls, {"free_slots": 1})["job"]
        self.assertEqual(job_id, grant["job_id"])
        self.service.accept(self.tls, job_id, {"inputs_verified": True})
        self.report(self.tls, self.inventory([base]))


class CapabilityAndSelectionTests(CacheWorld):
    def test_the_epoch_derives_from_the_enrollment_uuid_and_differs_for_another_enrollment(self) -> None:
        uuid = self.db.query("SELECT enrollment_uuid FROM machine_identities WHERE machine_id=?", (MACHINE,))[0][0]
        self.assertEqual(cache_epoch(uuid), self.epoch())
        self.assertEqual(32, len(self.epoch()))
        self.enroll("second-machine", name="second")
        self.assertNotEqual(self.epoch(), self.cache.epoch_of("second-machine"))

    def test_the_controller_offers_a_versioned_capability_first_and_only_on_a_tls_session(self) -> None:
        answer = self.report(self.tls, None)
        offered = answer["capabilities"]["project_cache"]
        self.assertEqual({"versions": [1, 2], "cache_epoch": self.epoch(), "cap_bytes": self.cache.cap_bytes}, offered)
        validate("reportCapabilities", answer["capabilities"])
        self.assertNotIn("capabilities", self.report(self.ssh, None), "an SSH session is never offered it")
        self.assertNotIn("capabilities", self.report({**self.tls, "transport": None}, None), "a session that names no transport is never offered it")
        self.assertNotIn("capabilities", self.report({key: value for key, value in self.tls.items() if key != "transport"}, None))
        self.cache.cap_bytes = 0
        self.assertEqual(0, self.report(self.tls, None)["capabilities"]["project_cache"]["cap_bytes"], "a cap of 0 is offered: the worker's eviction runs (W2c-2)")

    def test_a_malformed_inventory_refuses_only_that_field(self) -> None:
        self.report(self.tls, self.inventory(["a" * 40]))
        self.assertIsNotNone(self.cache.fresh_inventory(MACHINE))
        answer = self.report(self.tls, {"version": 3, "projects": []})
        self.assertTrue(answer["recorded"])
        self.assertIsNone(self.cache.fresh_inventory(MACHINE), "an unknown version clears the inventory: that machine gets full bundles")
        self.assertTrue(self.report(self.tls, {"version": 1, "projects": [{"cache_key": "x"}]})["recorded"])
        with self.assertRaises(ProtocolError):
            validate("projectCacheInventory", {"version": 1, "projects": [{"cache_key": "x"}]})

    def test_selection_needs_shipped_and_reported_and_an_ancestor_and_each_leg_alone_gives_a_full_bundle(self) -> None:
        c1, c2, c3 = self.commits
        first = self.stage(c1)
        self.assertEqual([], self.prerequisites(first), "no inventory and no record: today's full bundle with no prerequisites")
        self.assertEqual([], bundle_prerequisites(self.cache.bundle_path(first, 1)))
        self.report(self.tls, self.inventory([]))
        self.assertEqual(first, self.service.offer(self.tls, {"free_slots": 1})["job"]["job_id"])
        self.service.accept(self.tls, first, {"inputs_verified": True})
        self.report(self.tls, self.inventory([c1]))
        shipped = self.stage(c3)
        self.assertEqual([c1], self.prerequisites(shipped))
        self.assertEqual([c1], bundle_prerequisites(self.cache.bundle_path(shipped, 1)), "the header lists exactly the chosen prerequisites")
        # reported but never shipped: a real commit the machine claims, which the controller never sent
        self.report(self.tls, self.inventory([c1, c2]))
        self.assertEqual([c1], self.prerequisites(self.stage(c3)), "c2 is reported and was never shipped, so it is not used")
        # shipped but not reported
        self.report(self.tls, self.inventory([]))
        self.assertEqual([], self.prerequisites(self.stage(c3)))
        # reported under another key or epoch
        self.report(self.tls, self.inventory([c1], key="f" * 32))
        self.assertEqual([], self.prerequisites(self.stage(c3)))
        self.report(self.tls, self.inventory([c1], epoch="e" * 32))
        self.assertEqual([], self.prerequisites(self.stage(c3)))
        # shipped and reported, but rewritten history: the base is not a descendant
        self.report(self.tls, self.inventory([c1]))
        self.assertEqual([], self.prerequisites(self.stage(self.unrelated)))
        # a stale report counts as empty
        self.advance(seconds=300)
        self.assertEqual([], self.prerequisites(self.stage(c3)))

    def test_the_grant_carries_the_cache_fields_only_for_a_tls_session_with_a_fresh_inventory(self) -> None:
        c1, _, c3 = self.commits
        self.ship_and_report(c1)
        job_id = self.stage(c3)
        grant = self.service.offer(self.tls, {"free_slots": 1})["job"]
        validate("grant", grant)
        self.assertEqual(([c1], 1), (grant["bundle_prerequisites"], grant["input_generation"]))
        size = next(item["bytes"] for item in grant["inputs"] if item["name"] == "bundle")
        self.assertEqual(600 + -(-size // (1 << 20)), grant["accept_seconds"])
        self.assertEqual(job_id, grant["job_id"])
        older = self.stage(self.commits[1])      # a job for an older worker's schema carries none of the fields (no cache grant)
        self.assertNotIn("bundle_prerequisites", {**self.service.grant(self.db.query("SELECT * FROM worker_jobs WHERE job_id=?", (older,))[0], self.ssh)})

    def test_an_accept_records_the_base_for_a_tls_machine_that_holds_a_cache_and_keeps_16_rows(self) -> None:
        c1 = self.commits[0]
        self.ship_and_report(c1)
        rows = self.db.query("SELECT machine_id,repository_id,object_format,base_sha FROM machine_project_bases")
        self.assertEqual([(MACHINE, REPO, "sha1", c1)], [tuple(row) for row in rows])
        with self.db.transaction() as connection:
            for index in range(20):
                self.cache.record_shipped(connection, MACHINE, REPO, f"{index:040x}", "job-1", f"2026-11-22T00:00:{index:02d}+00:00")
        self.assertEqual(16, self.db.query("SELECT COUNT(*) FROM machine_project_bases")[0][0])


class SshFallbackTests(CacheWorld):
    """Test 27i (a), (c), (e), controller side: SSH or stdio keeps today's full transfer, and a cached grant from TLS is never served over another transport."""

    def test_27i_a_an_ssh_machine_is_never_offered_the_cache_even_when_its_worker_advertises_it(self) -> None:
        c1, _, c3 = self.commits
        answer = self.report(self.ssh, self.inventory([c1]))      # (the worker advertises a perfectly good inventory over SSH)
        self.assertNotIn("capabilities", answer)
        self.assertFalse(self.cache.has_inventory(MACHINE), "an inventory from a session that is not TLS is never kept")
        job_id = self.stage(c3)
        self.assertEqual([], self.prerequisites(job_id))
        grant = self.service.offer(self.ssh, {"free_slots": 1})["job"]
        self.assertTrue({"bundle_prerequisites", "input_generation", "accept_seconds"}.isdisjoint(grant))
        path, digest, size = self.service.input_file(self.ssh, job_id, "bundle")
        self.assertEqual((digest, size), file_sha256(path))
        self.service.accept(self.ssh, job_id, {"inputs_verified": True})
        self.assertEqual([], self.db.query("SELECT * FROM machine_project_bases"), "no record is written for a machine that holds no cache")

    def test_27i_c_a_cached_grant_from_tls_is_converted_to_full_and_no_cache_bytes_leave_over_ssh(self) -> None:
        c1, _, c3 = self.commits
        self.ship_and_report(c1)
        job_id = self.stage(c3)
        self.assertEqual([c1], self.prerequisites(job_id))
        incremental = file_sha256(self.cache.bundle_path(job_id, 1))
        grant = self.service.offer(self.tls, {"free_slots": 1})["job"]      # (granted on TLS with a cached grant)
        self.assertEqual([c1], grant["bundle_prerequisites"])
        # the machine reconnects over SSH: its report drops the inventory, and its next offer re-hands the granted job as a full transfer
        self.assertNotIn("capabilities", self.report(self.ssh, self.inventory([c1])))
        with self.assertRaises(WorkerRefusal) as refused:      # (a direct download of the cached bundle is refused with no bytes, before any conversion)
            self.service.input_file(self.ssh, job_id, "bundle")
        self.assertEqual("cache_not_offered", refused.exception.code)
        again = self.service.offer(self.ssh, {"free_slots": 1, "holding": []})["job"]
        self.assertEqual(job_id, again["job_id"])
        self.assertTrue({"bundle_prerequisites", "input_generation", "accept_seconds"}.isdisjoint(again))
        self.assertEqual([], self.prerequisites(job_id))
        path, digest, size = self.service.input_file(self.ssh, job_id, "bundle")
        self.assertNotEqual(incremental, (digest, size))
        self.assertEqual([], bundle_prerequisites(path), "the machine gets the full bundle")
        self.assertEqual((digest, size), file_sha256(path))
        event = self.db.query("SELECT from_generation,to_generation,rebase_request_id,prerequisites_json FROM worker_job_input_events WHERE job_id=?", (job_id,))[0]
        self.assertEqual((1, 2, None, json.dumps([c1])), tuple(event))
        self.assertEqual("GRANTED", self.db.query("SELECT state FROM worker_jobs WHERE job_id=?", (job_id,))[0][0], "uncharged: the job is still the machine's, now with a full bundle")

    def test_27i_e_direct_cache_route_requests_over_an_ssh_session_are_refused_with_no_bytes(self) -> None:
        c1, _, c3 = self.commits
        self.ship_and_report(c1)
        job_id = self.stage(c3)
        self.service.offer(self.tls, {"free_slots": 1})
        before = self.db.query("SELECT sha256,bytes,input_generation FROM worker_job_inputs WHERE job_id=? AND name='bundle'", (job_id,))[0]
        for call in (lambda: self.service.inputs_full(self.ssh, job_id, {"input_generation": 1, "rebase_request_id": "a" * 32}),
                     lambda: self.service.inputs_full({**self.tls, "transport": None}, job_id, {"input_generation": 1, "rebase_request_id": "a" * 32}),
                     lambda: self.service.input_file(self.ssh, job_id, "bundle")):
            with self.assertRaises(WorkerRefusal) as refused:
                call()
            self.assertEqual((409, "cache_not_offered"), (refused.exception.status, refused.exception.code))
        self.assertEqual(tuple(before), tuple(self.db.query("SELECT sha256,bytes,input_generation FROM worker_job_inputs WHERE job_id=? AND name='bundle'", (job_id,))[0]))
        self.assertFalse(self.cache.bundle_path(job_id, 2).exists(), "nothing was built")
        self.assertEqual([], self.db.query("SELECT * FROM worker_job_input_events"))


class RebaseTests(CacheWorld):
    """Test 26, controller side: POST inputs/full is idempotent on (job, rebase_request_id) and generation-checked."""

    REQUEST = "1" * 32

    def granted_incremental(self) -> tuple[str, dict]:
        c1, _, c3 = self.commits
        self.ship_and_report(c1)
        job_id = self.stage(c3)
        return job_id, self.service.offer(self.tls, {"free_slots": 1})["job"]

    def ask(self, job_id: str, generation: int = 1, request: str | None = None) -> dict:
        return self.service.inputs_full(self.tls, job_id, {"input_generation": generation, "rebase_request_id": request or self.REQUEST})

    def test_the_first_request_replaces_the_bundle_once_and_answers_grant_2(self) -> None:
        job_id, grant1 = self.granted_incremental()
        answer = self.ask(job_id)
        grant = answer["grant"]
        self.assertEqual((2, []), (grant["input_generation"], grant["bundle_prerequisites"]))
        bundle = next(item for item in grant["inputs"] if item["name"] == "bundle")
        self.assertNotEqual(bundle["sha256"], next(item for item in grant1["inputs"] if item["name"] == "bundle")["sha256"])
        path, digest, size = self.service.input_file(self.tls, job_id, "bundle")
        self.assertEqual((bundle["sha256"], bundle["bytes"]), (digest, size))
        self.assertEqual((digest, size), file_sha256(path))
        self.assertEqual([], bundle_prerequisites(path))
        events = self.db.query("SELECT old_sha256,new_sha256,rebase_request_id,prerequisites_json FROM worker_job_input_events WHERE job_id=?", (job_id,))
        self.assertEqual(1, len(events))
        self.assertEqual((self.REQUEST, json.dumps([self.commits[0]])), (events[0]["rebase_request_id"], events[0]["prerequisites_json"]))
        self.assertGreater(self.db.query("SELECT lease_expires_at FROM worker_jobs WHERE job_id=?", (job_id,))[0][0], self.now.isoformat(timespec="seconds"), "the accept window was restarted")

    def test_a_replay_a_lost_response_and_a_controller_restart_return_the_same_grant_and_build_nothing(self) -> None:
        job_id, _ = self.granted_incremental()
        first = self.ask(job_id)
        stamp = os.stat(self.cache.bundle_path(job_id, 2)).st_mtime_ns
        self.assertEqual(first, self.ask(job_id), "a lost response: the same request again")
        restarted = ProjectCache(self.db, self.runtime, authority_fingerprint=self.authority.fingerprint, clock=lambda: self.now)      # (a controller restart between the replacement and the answer)
        restarted.adapter = None      # (it cannot even build: a replay builds nothing)
        service = WorkerService(self.db, self.enrollment, self.runtime, clock=lambda: self.now, project_cache=restarted)
        self.assertEqual(first, service.inputs_full(self.tls, job_id, {"input_generation": 1, "rebase_request_id": self.REQUEST}))
        self.assertEqual(stamp, os.stat(self.cache.bundle_path(job_id, 2)).st_mtime_ns)
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM worker_job_input_events")[0][0])

    def test_concurrent_duplicate_requests_replace_the_bundle_once(self) -> None:
        job_id, _ = self.granted_incremental()
        answers: list[dict] = []
        errors: list[BaseException] = []

        def request() -> None:
            try:
                answers.append(self.ask(job_id))
            except BaseException as exc:      # noqa: BLE001
                errors.append(exc)
        threads = [threading.Thread(target=request) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        self.assertEqual([], errors)
        self.assertEqual(4, len(answers))
        self.assertTrue(all(answer == answers[0] for answer in answers))
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM worker_job_input_events")[0][0])

    def test_anything_else_is_refused_and_a_second_miss_releases_the_job_without_charge(self) -> None:
        job_id, _ = self.granted_incremental()
        with self.assertRaises(WorkerRefusal) as wrong:      # (names generation 2 while 1 is current)
            self.ask(job_id, 2)
        self.assertEqual("rebase_refused", wrong.exception.code)
        with self.assertRaises(ProtocolError):
            self.service.inputs_full(self.tls, job_id, {"input_generation": 1, "rebase_request_id": "short"})
        self.ask(job_id)
        with self.assertRaises(WorkerRefusal) as other:      # (generation 1 again with another id: not a replay)
            self.ask(job_id, 1, "2" * 32)
        self.assertEqual("rebase_refused", other.exception.code)
        self.assertEqual("GRANTED", self.db.query("SELECT state FROM worker_jobs WHERE job_id=?", (job_id,))[0][0])
        with self.assertRaises(WorkerRefusal) as miss:      # (a second miss names generation 2)
            self.ask(job_id, 2, "3" * 32)
        self.assertEqual("released", miss.exception.code)
        row = self.db.query("SELECT state,stop_kind,stop_proof FROM worker_jobs WHERE job_id=?", (job_id,))[0]
        self.assertEqual(("STOPPED", "never-accepted"), (row["state"], row["stop_kind"]))
        self.assertIn("not charged", row["stop_proof"])
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM worker_job_input_events")[0][0], "no third bundle was built")

    def test_a_job_whose_bundle_is_already_full_or_not_granted_is_not_rebased(self) -> None:
        c1 = self.commits[0]
        self.report(self.tls, self.inventory([]))
        job_id = self.stage(c1)
        with self.assertRaises(WorkerRefusal) as offered:      # (staged but not yet granted to the machine)
            self.ask(job_id)
        self.assertEqual("lease_gone", offered.exception.code)
        self.service.offer(self.tls, {"free_slots": 1})
        with self.assertRaises(WorkerRefusal) as full:
            self.ask(job_id)
        self.assertEqual("already_full", full.exception.code)
        self.service.accept(self.tls, job_id, {"inputs_verified": True})
        with self.assertRaises(WorkerRefusal) as accepted:
            self.ask(job_id)
        self.assertEqual("lease_gone", accepted.exception.code)

    def test_another_machines_job_is_unknown(self) -> None:
        job_id, _ = self.granted_incremental()
        with self.assertRaises(WorkerRefusal) as refused:
            self.service.inputs_full({**self.tls, "machine_id": "someone-else"}, job_id, {"input_generation": 1, "rebase_request_id": self.REQUEST})
        self.assertEqual("unknown_job", refused.exception.code)


if __name__ == "__main__":
    unittest.main()
