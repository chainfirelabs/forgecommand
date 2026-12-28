"""FC-PX-11 worker side, second slice: capability negotiation, inputs/full, and the post-accept fallback (real git, a stub controller, no network).

The numbers are the contract's tests: 6 (grant prerequisites against the header; a prerequisite missing from the cache asks for the full bundle, grant 2, the step runs and is not charged;
a second miss is released), 26 (the worker side: a lost response and a duplicate send the same id; a crash after the id, after grant 2 and after the download resumes without a new
request), 29 (the worker side: no capabilities, an unknown version, a strict refusal and an SSH session never send an inventory).  The last class is r2 S1's post-accept fallback.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import shutil
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from forgecommand.worker import executor as executor_module
from forgecommand.worker.client import ControllerUnreachable
from forgecommand.worker.executor import REBASE_FILE, JobAborted, JobExecution, JobFailed, PrerequisiteFailed, validate_grant
from forgecommand.worker.project_cache import CacheHold
from forgecommand.worker.runner import WorkerRunner
from forgecommand.worker.workcopy import WorkCopyError
from tests.test_px11_worker_cache import AUTHORITY, EPOCH, CacheWorld, Project, Simulated, git

ID = re.compile(r"[0-9a-f]{32}")


def answer(status: int, body: dict[str, Any]) -> SimpleNamespace:
    def error() -> tuple[str, str]:
        found = body.get("error")
        return (found.get("code", ""), found.get("message", "")) if isinstance(found, dict) else ("", "")
    return SimpleNamespace(status=status, json=lambda: body, error=error)


class Controller:
    """The controller's side of inputs/full (ProjectCache.rebase_full in Lane B's code): generation 1 + request naming 1 -> grant 2; a replay of the same id -> the same grant 2; a request
    naming 2 (a second miss) -> the job is released.  It also serves downloads and accepts."""

    def __init__(self) -> None:
        self.files: dict[str, Path] = {}
        self.posts: list[str] = []
        self.full: list[dict[str, Any]] = []
        self.generation = 1
        self.rebase_id: str | None = None
        self.grant_one: dict[str, Any] = {}
        self.full_bundle: Path | None = None
        self.lose_first_response = False
        self.bad_grant: Any = None      # (a function making the grant 2 this controller sends wrong)
        self.released = False
        self.accepts = 0
        self.stopped = 0

    def attach(self, job: JobExecution, full_bundle: Path) -> None:
        self.grant_one = copy.deepcopy(job.grant)
        self.full_bundle = full_bundle

    def grant_two(self) -> dict[str, Any]:
        grant = copy.deepcopy(self.grant_one)
        assert self.full_bundle is not None
        data = self.full_bundle.read_bytes()
        for item in grant["inputs"]:
            if item["name"] == "bundle":
                item["sha256"], item["bytes"] = hashlib.sha256(data).hexdigest(), len(data)
        grant.update(input_generation=2, bundle_prerequisites=[], accept_seconds=700)
        return self.bad_grant(grant) if self.bad_grant else grant

    def download(self, path: str, target: Path, *, expected_sha256: str, expected_bytes: int, max_bytes: int, pair: str | None = None, cancel: Any = None) -> None:  # noqa: ARG002
        name = path.rsplit("/", 1)[1]
        source = self.full_bundle if (name == "bundle" and self.generation == 2 and self.full_bundle) else self.files[name]
        data = source.read_bytes()
        if hashlib.sha256(data).hexdigest() != expected_sha256:
            raise ControllerUnreachable("The controller's input is not the one the grant described.")
        target.write_bytes(data)

    def post_json(self, path: str, body: dict, *, timeout: float | None = None) -> SimpleNamespace:  # noqa: ARG002
        kind = path.rsplit("/", 1)[1]
        self.posts.append(kind)
        if kind == "accept":
            self.accepts += 1
            return answer(200, {})
        if kind == "stopped":
            self.stopped += 1
            return answer(200, {})
        assert kind == "full", kind
        self.full.append(dict(body))
        wanted, request = body["input_generation"], body["rebase_request_id"]
        if self.generation == 1 and wanted == 1:
            self.generation, self.rebase_id = 2, request
            reply = answer(200, {"schema_version": "1.0", "grant": self.grant_two()})
        elif self.generation == 2 and wanted == 1 and request == self.rebase_id:
            reply = answer(200, {"schema_version": "1.0", "grant": self.grant_two()})
        elif self.generation == 2 and wanted == 2:
            self.released = True
            return answer(409, {"error": {"code": "released", "message": "released without a charge"}})
        else:
            return answer(409, {"error": {"code": "rebase_refused", "message": ""}})
        if self.lose_first_response:
            self.lose_first_response = False
            raise ControllerUnreachable("the response was lost")
        return reply


class NegotiationWorld(CacheWorld):
    def setUp(self) -> None:
        super().setUp()
        self.controller = Controller()
        self.client = self.controller      # type: ignore[assignment]  (the runner's client is read through self.client)
        patcher = patch.object(executor_module, "RETRY_SECONDS", (0, 0))
        patcher.start()
        self.addCleanup(patcher.stop)

    def scenario(self, *, damage: bool = True) -> tuple[Project, str, str, JobExecution]:
        """A seeded cache, then an incremental job whose prerequisite the cache cannot serve (a damaged object), and the controller ready to send the full bundle."""
        source = self.project()
        first = source.commit({"keep.txt": b"keep me\n" * 40})
        second = source.commit()
        self.drive(self.job(source.bundle(first, self.base / "a.bundle"), first))
        if damage:
            self.corrupt_blob(self.store(), git(source.path, "rev-parse", f"{first}:keep.txt"))
        job = self.job(source.bundle(second, self.base / "b.bundle", (first,)), second, prerequisites=(first,))
        self.controller.attach(job, source.bundle(second, self.base / "full.bundle"))
        self.controller.posts.clear()
        self.controller.accepts = 0
        return source, first, second, job

    def stored_grant(self, job: JobExecution) -> dict[str, Any]:
        return json.loads(self.runner.ledger.query("SELECT grant_json FROM jobs WHERE job_id=?", (job.job_id,))[0]["grant_json"])

    def restart(self) -> WorkerRunner:
        """A new worker process on the same files: its resume_jobs takes up the stored jobs (here only as far as the fetch)."""
        runner = WorkerRunner(self.config)
        self.addCleanup(runner.stopping.set)
        runner.enrolled_authority_digest = lambda: AUTHORITY      # type: ignore[method-assign]
        runner.cache_epoch = EPOCH
        runner.client = lambda: self.controller      # type: ignore[method-assign]
        runner.project_cache = self.cache
        with patch.object(JobExecution, "_life", lambda self: self._fetch()):
            runner.resume_jobs()
            for job in list(runner.jobs.values()):
                self.assertTrue(job.finished.wait(60))
        return runner

    def crash_at(self, job: JobExecution, name: str) -> None:
        def boundary(seen: str) -> None:
            if seen == name:
                raise Simulated(name)
        job.boundary = boundary      # type: ignore[method-assign]


class SixTests(NegotiationWorld):
    def test_6_a_missing_prerequisite_asks_for_the_full_bundle_and_the_step_runs_uncharged(self) -> None:
        source, first, second, job = self.scenario()
        self.drive(job)
        self.assertEqual(["full", "accept"], self.controller.posts, "one rebase request, one accept, nothing reported as failed")
        request = self.controller.full[0]
        self.assertEqual({"input_generation", "rebase_request_id"}, set(request))
        self.assertEqual(1, request["input_generation"])
        self.assertRegex(request["rebase_request_id"], ID)
        self.assertEqual(2, job.input_generation)
        self.assertEqual(2, self.stored_grant(job)["input_generation"], "grant 2 replaced the stored grant_json")
        self.assertEqual([], job.grant["bundle_prerequisites"])
        header = git(source.path, "bundle", "list-heads", str(job.directory / "inputs" / "bundle"))
        self.assertIn(second, header)
        self.assertEqual(second, git(job.workcopy.work, "rev-parse", "HEAD"))
        self.assertEqual(0, self.controller.stopped)
        self.assertFalse(self.controller.released)
        self.assertEqual(2, self.cache.read_meta(self.key())["generation"], "the full bundle reseeded the damaged project")
        self.assertEqual(request["rebase_request_id"], json.loads((job.directory / REBASE_FILE).read_text())["first"]["request_id"])

    def test_6_a_prerequisite_the_cache_never_had_also_asks_for_the_full_bundle(self) -> None:
        source, _first, second, job = self.scenario(damage=False)
        shutil.rmtree(self.store())
        self.drive(job)
        self.assertEqual(["full", "accept"], self.controller.posts)
        self.assertEqual(second, git(job.workcopy.work, "rev-parse", "HEAD"))
        self.assertIsNotNone(source)

    def test_6_prerequisites_that_differ_from_the_header_are_refused_before_accept_then_the_full_bundle_is_used(self) -> None:
        source = self.project()
        first, second = source.commit(), source.commit()
        self.drive(self.job(source.bundle(first, self.base / "a.bundle"), first))
        job = self.job(source.bundle(second, self.base / "b.bundle"), second, prerequisites=(first,))      # (a full bundle where the grant says incremental)
        self.controller.attach(job, source.bundle(second, self.base / "full.bundle"))
        self.controller.posts.clear()
        self.drive(job)
        self.assertEqual(["full", "accept"], self.controller.posts, "the mismatch was caught before the accept")
        self.assertEqual(second, git(job.workcopy.work, "rev-parse", "HEAD"))

    def test_6_a_second_miss_is_a_new_id_naming_generation_2_and_the_job_is_released_never_accepted(self) -> None:
        _source, _first, _second, job = self.scenario()
        self.controller.bad_grant = lambda grant: {**grant, "bundle_prerequisites": [_first]}      # (grant 2 that is not a full bundle fails its own validation)
        with self.assertRaises(JobAborted) as caught:
            job.fetch()
        self.assertIn("not charged", str(caught.exception))
        self.assertEqual(["full", "full"], self.controller.posts, "no accept was sent")
        one, two = self.controller.full
        self.assertEqual((1, 2), (one["input_generation"], two["input_generation"]))
        self.assertNotEqual(one["rebase_request_id"], two["rebase_request_id"])
        self.assertRegex(two["rebase_request_id"], ID)
        self.assertTrue(self.controller.released)
        self.assertEqual(1, job.input_generation, "grant 2 was never adopted")
        self.assertNotIn("grant", json.loads((job.directory / REBASE_FILE).read_text()))

    def test_6_a_full_bundle_that_grant_2_ships_damaged_is_a_second_miss(self) -> None:
        _source, _first, _second, job = self.scenario()
        data = bytearray(self.controller.full_bundle.read_bytes())      # type: ignore[union-attr]
        data[-30] ^= 0xFF
        self.controller.full_bundle.write_bytes(bytes(data))      # type: ignore[union-attr]
        with self.assertRaises(JobAborted):
            job.fetch()
        self.assertEqual(["full", "full"], self.controller.posts)
        self.assertEqual([1, 2], [item["input_generation"] for item in self.controller.full])
        self.assertTrue(self.controller.released)

    def test_6_a_grant_2_for_another_lease_or_without_a_higher_generation_is_a_second_miss(self) -> None:
        for change in (lambda g: {**g, "lease_id": "someone-else"}, lambda g: {**g, "input_generation": 1}, lambda g: {**g, "packet_sha256": "0" * 64}):
            with self.subTest():
                self.tearDown()
                self.setUp()
                _source, _first, _second, job = self.scenario()
                self.controller.bad_grant = change
                with self.assertRaises(JobAborted):
                    job.fetch()
                self.assertEqual(["full", "full"], self.controller.posts)

    def test_the_accept_window_the_grant_states_is_the_allowance(self) -> None:
        source = self.project()
        first = source.commit()
        job = self.job(source.bundle(first, self.base / "a.bundle"), first)
        job.grant["accept_seconds"] = 700
        clock = iter([1000.0, 1701.0] + [9999.0] * 10)
        with patch.object(executor_module, "boottime", lambda: next(clock)), self.assertRaises(JobAborted) as caught:
            job.fetch()
        self.assertIn("accept window", str(caught.exception))
        self.assertNotIn("accept", self.controller.posts)
        job = self.job(source.bundle(first, self.base / "b.bundle"), first)
        job.grant["accept_seconds"] = 700
        job.fetch()      # (inside the window the accept goes out)
        self.assertEqual(["accept"], self.controller.posts)


class TwentySixTests(NegotiationWorld):
    def test_26_a_lost_response_sends_the_same_id_again_and_nothing_is_built_twice(self) -> None:
        _source, _first, second, job = self.scenario()
        self.controller.lose_first_response = True
        self.drive(job)
        self.assertEqual(["full", "full", "accept"], self.controller.posts)
        one, two = self.controller.full
        self.assertEqual(one, two, "the same request, the same id")
        self.assertEqual(second, git(job.workcopy.work, "rev-parse", "HEAD"))
        self.assertEqual(2, job.input_generation)

    def test_26_a_crash_after_the_id_is_persisted_and_before_the_post_sends_that_id_after_the_restart(self) -> None:
        _source, _first, second, job = self.scenario()
        self.crash_at(job, "rebase-id-persisted")
        with self.assertRaises(Simulated):
            job.fetch()
        self.assertEqual([], self.controller.full, "the request never went out")
        stored = json.loads((job.directory / REBASE_FILE).read_text())
        self.assertEqual({"first"}, set(stored))
        self.assertRegex(stored["first"]["request_id"], ID)
        runner = self.restart()
        self.assertEqual([stored["first"]["request_id"]], [item["rebase_request_id"] for item in self.controller.full])
        self.assertEqual(1, self.controller.accepts)
        resumed = runner.jobs[job.job_id]
        self.assertEqual(2, resumed.input_generation)
        self.assertEqual(second, git(resumed.workcopy.store, "rev-parse", "refs/forgecommand/base"))

    def test_26_a_crash_after_grant_2_is_persisted_and_before_the_download_resumes_with_no_new_request(self) -> None:
        _source, _first, second, job = self.scenario()
        self.crash_at(job, "grant-persisted")
        with self.assertRaises(Simulated):
            job.fetch()
        self.assertEqual(1, len(self.controller.full))
        stored = json.loads((job.directory / REBASE_FILE).read_text())
        self.assertEqual(2, stored["grant"]["input_generation"])
        self.assertNotEqual(self.controller.full_bundle.read_bytes(), (job.directory / "inputs" / "bundle").read_bytes(), "the download had not happened")      # type: ignore[union-attr]
        runner = self.restart()
        self.assertEqual(1, len(self.controller.full), "the stored grant 2 was used; no second request")
        self.assertEqual(1, self.controller.accepts)
        self.assertEqual(second, git(runner.jobs[job.job_id].workcopy.store, "rev-parse", "refs/forgecommand/base"))
        self.assertEqual(2, json.loads(self.runner.ledger.query("SELECT grant_json FROM jobs WHERE job_id=?", (job.job_id,))[0]["grant_json"])["input_generation"])

    def test_26_a_crash_between_the_download_and_the_accept_resumes_and_accepts_once(self) -> None:
        _source, _first, second, job = self.scenario()
        self.crash_at(job, "before-accept")
        with self.assertRaises(Simulated):
            job.fetch()
        self.assertEqual(0, self.controller.accepts)
        self.assertEqual(2, job.input_generation)
        # (the lock the crashed hold kept is released by the finally of _fetch, as a real exit would release it with the process)
        runner = self.restart()
        self.assertEqual(1, len(self.controller.full))
        self.assertEqual(1, self.controller.accepts)
        self.assertEqual(second, git(runner.jobs[job.job_id].workcopy.store, "rev-parse", "refs/forgecommand/base"))

    def test_26_a_crash_in_the_second_request_resends_the_same_second_id_and_releases(self) -> None:
        _source, first, _second, job = self.scenario()
        self.controller.bad_grant = lambda grant: {**grant, "bundle_prerequisites": [first]}
        original = JobExecution.post_rebase
        sent: list[dict[str, Any]] = []

        def post(self_: JobExecution, request: dict[str, Any]) -> Any:
            sent.append(dict(request))
            if request["input_generation"] == 2 and len(sent) == 2:
                raise Simulated("before the second request")
            return original(self_, request)
        with patch.object(JobExecution, "post_rebase", post), self.assertRaises(Simulated):
            job.fetch()
        self.assertEqual({"first", "second"}, set(json.loads((job.directory / REBASE_FILE).read_text())))
        self.restart()
        self.assertTrue(self.controller.released)
        self.assertEqual(0, self.controller.accepts)
        self.assertEqual(sent[1]["request_id"], self.controller.full[-1]["rebase_request_id"])


class ReportWorld(unittest.TestCase):
    """report_once against a stub client that answers as scripted."""

    def setUp(self) -> None:
        import tempfile

        from forgecommand.worker.config import WorkerConfig
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.config = WorkerConfig(root=root, controller="127.0.0.1:1", machine_id="machine-1")
        self.config.jobs_dir.mkdir()
        self.runner = WorkerRunner(self.config, stop_guard_enabled=True)      # (PX-R9 B4: these tests count the report fields; the guard field is absent for a qualified guard-on worker)
        self.addCleanup(self.runner.stopping.set)
        self.runner.enrolled_authority_digest = lambda: AUTHORITY      # type: ignore[method-assign]
        self.sent: list[dict[str, Any]] = []
        self.script: list[Any] = []
        for name, value in (("build_report", lambda *a, **k: {"schema_version": "1.0"}), ("run_self_test", lambda *a, **k: {})):
            patcher = patch(f"forgecommand.worker.runner.{name}", value)
            patcher.start()
            self.addCleanup(patcher.stop)
        outer = self

        class Client:
            def post_json(self, path: str, body: dict, *, timeout: float | None = None) -> SimpleNamespace:  # noqa: ARG002
                outer.sent.append(copy.deepcopy(body))
                item = outer.script.pop(0)
                if isinstance(item, Exception):
                    raise item
                return item(body) if callable(item) else item
        self.client = Client()
        self.runner.client = lambda: self.client      # type: ignore[method-assign]

    @staticmethod
    def offer(versions: Any = (1,), epoch: Any = EPOCH, cap: Any = 10 ** 9) -> SimpleNamespace:
        return answer(200, {"schema_version": "1.0", "commands": [], "capabilities": {"project_cache": {"versions": list(versions) if isinstance(versions, tuple) else versions, "cache_epoch": epoch, "cap_bytes": cap}}})

    @staticmethod
    def plain() -> SimpleNamespace:
        return answer(200, {"schema_version": "1.0", "commands": []})

    def report(self, *answers: Any) -> list[dict[str, Any]]:
        self.script = list(answers)
        before = len(self.sent)
        self.runner.report_once()
        return self.sent[before:]


class TwentyNineTests(ReportWorld):
    def test_29_an_answer_without_capabilities_never_gets_an_inventory_and_sets_no_epoch(self) -> None:
        first = self.report(self.plain())
        self.assertNotIn("project_cache", first[0])
        second = self.report(self.plain())
        self.assertNotIn("project_cache", second[0])
        self.assertIsNone(self.runner.cache_epoch)
        self.assertIsNone(self.runner.cache_identity())

    def test_29_an_offered_version_1_sets_the_epoch_and_the_cap_and_the_next_report_carries_the_inventory(self) -> None:
        self.assertNotIn("project_cache", self.report(self.offer(cap=12345))[0], "the first report is sent before anything was offered")
        self.assertEqual((EPOCH, 12345), (self.runner.cache_epoch, self.runner.cache_cap_bytes))
        sent = self.report(self.offer(cap=12345))[0]
        self.assertEqual({"version": 1, "projects": []}, sent["project_cache"], "an empty inventory still says this worker speaks version 1")

    def test_29_an_offer_of_versions_1_and_2_is_answered_with_a_version_2_inventory_and_an_offer_of_1_alone_keeps_1(self) -> None:
        """PX-11 W3 (C9, S5): version 2 is how this worker tells the controller it takes forget_projects; an older controller (1 alone) keeps version 1."""
        self.report(self.offer(versions=(1, 2)))
        self.assertEqual(2, self.runner.cache_version)
        sent = self.report(self.offer(versions=(1, 2)))[0]
        self.assertEqual({"version": 2, "projects": []}, sent["project_cache"])
        sent = self.report(self.offer(versions=(1,)))[0]
        self.assertEqual({"version": 2, "projects": []}, sent["project_cache"], "this report answers the previous offer")
        self.assertEqual(1, self.runner.cache_version)
        self.assertEqual(1, self.report(self.offer())[0]["project_cache"]["version"])
        self.report(self.plain())
        self.assertIsNone(self.runner.cache_version)

    def test_29_the_inventory_names_the_projects_with_the_cache_epoch_the_schema_requires(self) -> None:
        self.report(self.offer())
        identity = self.runner.cache_identity()
        assert identity is not None
        from forgecommand.worker.project_cache import ProjectCache
        cache = ProjectCache(self.config.root, self.config.jobs_dir)
        context = identity.context("repo-1", "sha1")
        store = cache.key_directory(context.key) / "store.git"
        subprocess_env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
        store.mkdir(parents=True)
        import subprocess
        subprocess.run(["git", "init", "-q", "--bare", str(store)], check=True, env=subprocess_env)
        base = "a" * 40
        cache.write_meta(context, 1, [base])
        sent = self.report(self.offer())[0]["project_cache"]
        self.assertEqual(1, sent["version"])
        self.assertEqual([{"cache_key": context.key, "repository_id": "repo-1", "object_format": "sha1", "cache_epoch": EPOCH, "bases": [base]}], sent["projects"])

    def test_29_an_unknown_version_only_or_a_malformed_offer_means_no_cache(self) -> None:
        for offered in (self.offer(versions=(2,)), self.offer(versions=[]), self.offer(versions="1"), self.offer(versions=[True]), self.offer(epoch="short"), self.offer(epoch=None), self.offer(cap=0),
                        self.offer(cap="big"), answer(200, {"schema_version": "1.0", "capabilities": "nope"}), answer(200, {"schema_version": "1.0", "capabilities": {"project_cache": []}})):
            with self.subTest():
                self.runner.cache_epoch = EPOCH      # (something was negotiated before)
                self.report(offered)
                self.assertIsNone(self.runner.cache_epoch)
                self.assertIsNone(self.runner.cache_cap_bytes)
                self.assertNotIn("project_cache", self.report(self.plain())[0])

    def test_29_a_later_answer_without_the_offer_clears_what_was_negotiated(self) -> None:
        self.report(self.offer())
        self.assertIn("project_cache", self.report(self.plain())[0], "the last answer offered it, so this report carries the inventory")
        self.assertIsNone(self.runner.cache_epoch)
        self.assertNotIn("project_cache", self.report(self.plain())[0])

    def test_29_a_strict_refusal_resends_without_the_field_and_sends_no_inventory_until_it_is_offered_again(self) -> None:
        self.report(self.offer())

        def strict(body: dict) -> SimpleNamespace:
            if "project_cache" in body:
                return answer(400, {"schema_version": "1.0", "error": {"code": "bad_request", "message": "The report body is not valid at project_cache."}})
            return self.plain()
        sent = self.report(strict, strict)
        self.assertEqual(2, len(sent), "refused once, then sent again at once")
        self.assertIn("project_cache", sent[0])
        self.assertNotIn("project_cache", sent[1])
        self.assertEqual({k: v for k, v in sent[0].items() if k != "project_cache"}, sent[1], "only the optional field was dropped")
        self.assertIsNone(self.runner.cache_epoch)
        for _ in range(2):
            self.assertNotIn("project_cache", self.report(self.plain())[0])
        self.report(self.offer())
        self.assertIn("project_cache", self.report(self.plain())[0], "a new answer offered version 1 again")

    def test_29_a_refusal_of_a_report_that_carried_no_inventory_is_not_resent(self) -> None:
        sent = self.report(answer(400, {"error": {"code": "bad_request", "message": ""}}))
        self.assertEqual(1, len(sent))

    def test_29_an_unreachable_controller_keeps_what_was_negotiated(self) -> None:
        self.report(self.offer())
        self.report(ControllerUnreachable("down"))
        self.assertEqual(EPOCH, self.runner.cache_epoch)

    def test_29_an_ssh_stdio_session_never_sends_an_inventory_even_when_v1_is_offered(self) -> None:
        self.runner.transport = self.client
        for _ in range(2):
            sent = self.report(self.offer())
            self.assertNotIn("project_cache", sent[0])
        self.assertIsNone(self.runner.cache_epoch)
        self.assertIsNone(self.runner.cache_identity())

    def test_29_a_pod_never_sends_an_inventory_even_when_v1_is_offered(self) -> None:
        for name, value in (("single_job", True), ("pod_only", object())):
            with self.subTest(name):
                self.runner.transport, self.runner.single_job, self.runner.pod_only = None, False, None
                setattr(self.runner, name, value)
                self.report(self.offer())
                self.assertNotIn("project_cache", self.report(self.offer())[0])
                self.assertIsNone(self.runner.cache_epoch)

    def test_29_a_transport_that_becomes_ssh_after_an_offer_stops_the_inventory(self) -> None:
        self.report(self.offer())
        self.runner.transport = self.client
        self.assertNotIn("project_cache", self.report(self.offer())[0])


class GrantFieldTests(unittest.TestCase):
    def grant(self, **more: Any) -> dict[str, Any]:
        return {"job_id": "job-1", "kind": "STEP", "dispatch_id": "d-1", "runner_id": "r-1", "attempt_id": None, "lease_id": None, "packet_sha256": "a" * 64, "base_sha": "b" * 40,
                "heartbeat_seconds": 30, "lease_seconds": 60, "endpoint": "e-1", "inputs": [{"name": "packet", "sha256": "a" * 64, "bytes": 5}, {"name": "bundle", "sha256": "c" * 64, "bytes": 9}], **more}

    def test_the_three_cache_fields_are_read_even_where_the_protocol_schema_does_not_list_them_yet(self) -> None:
        validate_grant(self.grant(bundle_prerequisites=["c" * 40], input_generation=2, accept_seconds=700))
        validate_grant(self.grant())

    def test_a_bad_cache_field_is_a_plain_words_refusal(self) -> None:
        for more in ({"bundle_prerequisites": "x"}, {"bundle_prerequisites": ["zz"]}, {"bundle_prerequisites": ["c" * 40] * 5}, {"input_generation": 3}, {"input_generation": True},
                     {"accept_seconds": 0}, {"accept_seconds": "700"}, {"accept_seconds": 86401}):
            with self.subTest(more), self.assertRaises(JobFailed) as caught:
                validate_grant(self.grant(**more))
            self.assertIn("project cache fields", str(caught.exception))


class PostAcceptFallbackTests(NegotiationWorld):
    def incremental(self) -> tuple[Project, str, str, JobExecution]:
        """A healthy cache and an incremental job (the cache serves it), so the pre-accept proof passes."""
        source, first, second, job = self.scenario(damage=False)
        return source, first, second, job

    def test_a_failed_hard_linked_clone_after_accept_is_rebuilt_from_the_cache_by_a_plain_copy_and_the_job_runs_uncharged(self) -> None:
        source, _first, second, job = self.incremental()

        def broken(hold: CacheHold, job_store: Path, base_sha: str) -> None:  # noqa: ARG001
            hold.cache.write_record(job_store.parent, "intent", hold.context.key, hold.generation)
            job_store.mkdir(parents=True, exist_ok=True)
            (job_store / "half-made").write_text("x")
            raise WorkCopyError("The job's repository could not be cloned from the project cache (no space).")
        with patch.object(CacheHold, "clone_into", broken):
            self.drive(job)
        self.assertEqual(["accept"], self.controller.posts, "accepted once, no request for the full project, nothing failed")
        self.assertEqual(0, self.controller.stopped)
        self.assertTrue(job.workcopy.from_cache)
        self.assertEqual(second, git(job.workcopy.work, "rev-parse", "HEAD"))
        self.assertFalse((job.workcopy.store / "half-made").exists())
        self.assertEqual("none", self.cache.read_record(job.directory)["state"], "a plain copy pins no generation")
        cache_files = {path.stat().st_ino for path in (self.store() / "objects").rglob("*") if path.is_file()}
        shared = [path for path in (job.workcopy.store / "objects").rglob("*") if path.is_file() and path.stat().st_ino in cache_files]
        self.assertEqual([], shared, "no object file of the job store is a hard link of the cache")
        git(job.workcopy.store, "fsck", "--no-dangling")
        shutil.rmtree(self.cache.root)      # (and the job is independent of the cache, as test 8 requires)
        self.assertEqual(second, git(job.workcopy.work, "log", "-1", "--format=%H"))
        self.assertIsNotNone(source)

    def test_when_the_cache_store_is_unusable_after_accept_the_job_fails_as_a_prerequisite_failure(self) -> None:
        """With the hard-linked clone AND the plain copy both failing after accept, the worker raises ``PrerequisiteFailed``; the executor's failure path then sends the stop notice with
        ``cause: prerequisite`` (tests/test_px11_worker_stop_cause.py), which the controller honours without charging the attempt."""
        _source, _first, _second, job = self.incremental()

        def broken(hold: CacheHold, job_store: Path, base_sha: str) -> None:  # noqa: ARG001
            raise WorkCopyError("no space")
        with patch.object(CacheHold, "clone_into", broken), patch.object(CacheHold, "copy_into", broken), self.assertRaises(PrerequisiteFailed):
            job.fetch()
        self.assertEqual(["accept"], self.controller.posts, "the accept had already been sent")

    def test_a_clone_failure_with_a_full_bundle_still_takes_todays_path(self) -> None:
        source = self.project()
        base = source.commit()
        job = self.job(source.bundle(base, self.base / "a.bundle"), base)
        with patch.object(CacheHold, "clone_into", lambda *a, **k: (_ for _ in ()).throw(WorkCopyError("no space"))):
            self.drive(job)
        self.assertFalse(job.workcopy.from_cache)
        self.assertEqual(base, git(job.workcopy.work, "rev-parse", "HEAD"))


if __name__ == "__main__":
    unittest.main()
