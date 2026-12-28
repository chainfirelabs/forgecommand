"""PX-11 W3 worker side (D6, D9 r1, Test 15): the ``forget_projects`` command, and the 512 MiB bundle cap on every path (D6 is deferred, ECO-D-163).

Real git, real files, real locks (the cache world of test_px11_worker_cache); the runner's command path without its threads and reports.
"""
from __future__ import annotations

import shutil
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import tests  # noqa: F401
from forgecommand.worker.executor import INPUT_CAPS, _download_one, input_cap
from forgecommand.worker.project_cache import ProjectLock
from forgecommand.worker.runner import WorkerRunner
from forgecommand.worker_protocol import ProtocolError, validate
from tests.test_px11_worker_cache import EPOCH, NEEDS_GIT, CacheWorld

GIB = 1024 ** 3


def command(ids: Any, command_id: int = 2_000_000_007) -> dict[str, Any]:
    return {"command_id": command_id, "command": "forget_projects", "params": {"repository_ids": ids}, "requested_by": "ada"}


@unittest.skipUnless(NEEDS_GIT, "git is needed")
class ForgetTests(CacheWorld):
    def seed(self, *repositories: str, keep_jobs: bool = False) -> dict[str, str]:
        """One cold job per repository; its job directory is removed afterwards (the job is over, so it no longer pins the generation) unless ``keep_jobs``."""
        keys: dict[str, str] = {}
        for repository in repositories:
            source = self.project()
            sha = source.commit()
            job = self.job(source.bundle(sha, self.base / f"{repository}.bundle"), sha, repository_id=repository)
            self.drive(job)
            keys[repository] = self.key(self.context(repository))
            if not keep_jobs:
                shutil.rmtree(job.directory, ignore_errors=True)
        return keys

    def advertised(self) -> list[str]:
        return sorted(item["repository_id"] for item in self.cache.inventory(self.runner.cache_identity()))

    def ask(self, ids: Any) -> dict[str, Any]:
        return WorkerRunner._forget_projects(SimpleNamespace(_cache=lambda: self.cache, cache_identity=self.runner.cache_identity), command(ids))      # noqa: SLF001

    def test_15_the_named_projects_are_deleted_with_their_snapshots_and_the_others_stay(self) -> None:
        keys = self.seed("repo-a", "repo-b")
        self.assertEqual(["repo-a", "repo-b"], self.advertised())
        result = self.ask(["repo-a"])
        self.assertEqual(("forgotten", ["repo-a"], ["repo-b"]), (result["outcome"], result["forgotten"], result["remaining"]))      # mutant: the list is ignored
        self.assertFalse(self.cache.key_directory(keys["repo-a"]).exists())
        self.assertTrue(self.cache.store_path(keys["repo-b"]).is_dir())
        self.assertEqual(["repo-b"], self.advertised())
        validate("commandResult", {key: value for key, value in result.items()} | {"command": "forget_projects"})

    def test_15_null_forgets_every_project_and_a_repeat_is_harmless(self) -> None:
        keys = self.seed("repo-a", "repo-b")
        first = self.ask(None)
        self.assertEqual((["repo-a", "repo-b"], []), (first["forgotten"], first["remaining"]))
        self.assertEqual([], [key for key in keys.values() if self.cache.key_directory(key).exists()])
        again = self.ask(None)
        self.assertEqual(("forgotten", [], []), (again["outcome"], again["forgotten"], again["remaining"]))
        self.assertEqual("forgotten", self.ask(["repo-a"])["outcome"])      # (a project already gone is not an error)

    def test_15_a_project_a_running_job_still_uses_is_retired_not_advertised_and_deleted_after_the_job(self) -> None:
        keys = self.seed("repo-a", keep_jobs=True)
        result = self.ask(["repo-a"])
        self.assertEqual((["repo-a"], []), (result["forgotten"], result["remaining"]))
        self.assertIn("still used by a running job", result["detail"])
        self.assertTrue(self.cache.store_path(keys["repo-a"]).is_dir(), "the running job's objects are not pulled away")
        self.assertTrue(self.cache.read_meta(keys["repo-a"])["retire"])
        self.assertEqual([], self.advertised())      # mutant: a retired store is advertised again
        for directory in self.config.jobs_dir.iterdir():      # the job ends
            shutil.rmtree(directory)
        self.cache.enforce(10 * GIB, epoch=EPOCH)
        self.assertFalse(self.cache.key_directory(keys["repo-a"]).exists())

    def test_15_a_busy_project_is_left_and_still_named_in_remaining(self) -> None:
        keys = self.seed("repo-a")
        lock = ProjectLock(self.cache.key_directory(keys["repo-a"]))
        lock.acquire(0.0)
        try:
            result = self.ask(["repo-a"])
        finally:
            lock.release()
        self.assertEqual(([], ["repo-a"]), (result["forgotten"], result["remaining"]))      # mutant: a busy project is reported forgotten
        self.assertIn("busy", result["detail"])
        self.assertTrue(self.cache.store_path(keys["repo-a"]).is_dir())

    def test_15_an_unreadable_store_goes_only_with_all(self) -> None:
        keys = self.seed("repo-a")
        self.cache.meta_path(keys["repo-a"]).write_text("not json", encoding="utf-8")
        self.assertEqual([], self.ask(["repo-a"])["forgotten"])
        self.assertTrue(self.cache.key_directory(keys["repo-a"]).exists())
        result = self.ask(None)
        self.assertEqual("forgotten", result["outcome"])
        self.assertFalse(self.cache.key_directory(keys["repo-a"]).exists())

    def test_15_a_request_that_is_not_a_list_of_ids_is_refused_and_nothing_is_deleted(self) -> None:
        keys = self.seed("repo-a")
        for bad in ("repo-a", [1], [""], ["x" * 129], ["r"] * 65, True, {"a": 1}):
            result = self.ask(bad)
            self.assertEqual("refused", result["outcome"], bad)
            self.assertNotIn("forgotten", result)
        missing = WorkerRunner._forget_projects(SimpleNamespace(_cache=lambda: self.cache, cache_identity=self.runner.cache_identity), {"command_id": 2_000_000_008, "command": "forget_projects"})      # noqa: SLF001
        self.assertEqual("refused", missing["outcome"])
        self.assertTrue(self.cache.store_path(keys["repo-a"]).is_dir())

    def test_15_a_failure_reports_nothing_as_forgotten(self) -> None:
        def broken() -> Any:
            raise OSError("disk")
        result = WorkerRunner._forget_projects(SimpleNamespace(_cache=broken, cache_identity=lambda: None), command(None))      # noqa: SLF001
        self.assertEqual("failed", result["outcome"])
        self.assertNotIn("forgotten", result)

    def test_15_the_command_path_answers_with_the_command_name_and_keys_it_by_command_and_id(self) -> None:
        keys = self.seed("repo-a")
        self.runner.report_once = lambda: None      # type: ignore[method-assign]
        self.runner.stopping.set()
        self.runner._run_command(command(["repo-a"], 2_000_000_009))      # noqa: SLF001
        held = self.runner._command_results[("forget_projects", 2_000_000_009)]      # noqa: SLF001
        self.assertEqual(("forget_projects", "forgotten", ["repo-a"]), (held["command"], held["outcome"], held["forgotten"]))
        self.assertFalse(self.cache.key_directory(keys["repo-a"]).exists())
        validate("commandResult", held)


class BundleCapTests(unittest.TestCase):
    def test_the_schema_copy_is_byte_identical_to_the_pinned_copy(self) -> None:
        root = Path(__file__).resolve().parents[1]
        self.assertEqual((root / "tests" / "fixtures" / "px11" / "worker-protocol-v1.schema.3eb9126f.json").read_bytes(),      # batch 54: RC-F2h (swap_encrypted, 26390401) and RC-F3d (folders_mismatch cause, folders_cause_ok member, 7aee8052) merged
                         (root / "src" / "forgecommand" / "schemas" / "worker-protocol-v1.schema.json").read_bytes())

    def cap(self, grant: dict[str, Any], name: str = "bundle") -> int:
        return input_cap(grant, name)

    def test_the_bundle_cap_is_the_fixed_512_mib_whatever_the_grant_carries(self) -> None:
        fixed = INPUT_CAPS["bundle"]
        self.assertEqual(512 * 1024 ** 2, fixed)
        for grant in ({}, {"max_full_bundle_bytes": 4 * GIB}, {"max_full_bundle_bytes": 4 * GIB, "bundle_prerequisites": []}, {"bundle_prerequisites": ["1" * 40]}):
            self.assertEqual(fixed, self.cap(grant), grant)      # mutant: a grant member raises the cap

    def test_every_download_path_uses_the_fixed_cap_including_the_x2_helper(self) -> None:
        """``_download_one`` (X2, pod and non-pod alike) passes ``input_cap(grant, name)`` as ``max_bytes``: always the fixed 512 MiB."""
        fixed = INPUT_CAPS["bundle"]
        for single_job in (False, True):
            for grant in ({}, {"max_full_bundle_bytes": 4 * GIB}, {"bundle_prerequisites": []}):
                with self.subTest(single_job=single_job, grant=grant):
                    seen: list[int] = []
                    client = SimpleNamespace(download=lambda url, target, **kw: seen.append(kw["max_bytes"]))
                    job = SimpleNamespace(job_id="j-1", grant=grant, runner=SimpleNamespace(single_job=single_job), stop_waiting=lambda: False)
                    _download_one(job, client, {"name": "bundle", "sha256": "0" * 64, "bytes": 10}, Path("unused"), ("job-packet", "j-1"))      # type: ignore[arg-type]
                    self.assertEqual([fixed], seen)

    def test_the_schema_copy_has_no_max_full_bundle_bytes_member(self) -> None:
        grant = {"job_id": "j-1", "kind": "STEP", "dispatch_id": "d-1", "runner_id": "r-1", "attempt_id": None, "lease_id": None, "packet_sha256": "0" * 64, "base_sha": "1" * 40,
                 "inputs": [{"name": "packet", "sha256": "2" * 64, "bytes": 10}], "heartbeat_seconds": 30, "lease_seconds": 60, "endpoint": "e-1"}
        validate("grant", grant)
        with self.assertRaises(ProtocolError):
            validate("grant", {**grant, "max_full_bundle_bytes": GIB})


if __name__ == "__main__":
    unittest.main()
