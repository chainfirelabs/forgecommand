"""FC-PX-11 W1b-F (the worker's half of Lane B's W2c-2): the schema mirror, the echoed download window on SSH/stdio, and the cap-0 offer end to end."""
from __future__ import annotations

import json
import os
import unittest
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, ValidationError

from forgecommand.worker import stdio
from tests.test_px11_worker_cache import EPOCH
from tests.test_px11_worker_negotiation import ReportWorld
from tests.test_px11_worker_receive_bound import StdioSource

ROOT = Path(__file__).resolve().parent.parent
WORKER_SCHEMA = ROOT / "src" / "forgecommand" / "schemas" / "worker-protocol-v1.schema.json"
# Verbatim copies of the controller's schema at the commits that changed it (`git show <sha>:src/forgecommand/schemas/worker-protocol-v1.schema.json`).
# The worker branch alone carries 992585b3's; a tree joined with the controller (W2c-4: errorAnswer/errorCode) carries 4a36c4a3's; one joined with the PX-11 Sol repair (S2a insufficient_space, S2b workspace_estimate_default_bytes) carries 19f84e1e's; one joined with P3 (ECO-D-138: report.space_guard, spaceGuardReport) carries f9aefafa's; one joined with PX-R6 (ECO-D-143: spaceGuardReport.signal_bound, signalBound) carries 2a4f3eed's.
PINNED_CONTROLLER_SCHEMAS = {sha: ROOT / "tests" / "fixtures" / "px11" / f"worker-protocol-v1.schema.{sha}.json" for sha in ("992585b3", "4a36c4a3", "19f84e1e", "f9aefafa", "2a4f3eed", "cb7d8f96", "1f9e0d78", "c6067820", "eb23da47", "c125a777", "5a41fb11", "5f5cb8d8", "596ea5e1", "e7bacb0b", "6a93f150", "26390401", "7aee8052", "3eb9126f")}
CONTROLLER_SCHEMA = next((path for path in reversed(list(PINNED_CONTROLLER_SCHEMAS.values())) if path.read_bytes() == (ROOT / "src" / "forgecommand" / "schemas" / "worker-protocol-v1.schema.json").read_bytes()), PINNED_CONTROLLER_SCHEMAS["992585b3"])
BLOCKS = ("projectCacheInventory", "cacheKey", "reportCapabilities", "inputsFullRequest", "inputsFullAnswer", "grant", "report", "stoppedRequest")


def validator(name: str) -> Draft202012Validator:
    schema = json.loads(WORKER_SCHEMA.read_text(encoding="utf-8"))
    return Draft202012Validator({"$ref": f"#/$defs/{name}", "$defs": schema["$defs"]})


class SchemaMirror(unittest.TestCase):
    def test_the_workers_schema_is_byte_for_byte_a_pinned_controller_schema(self) -> None:
        self.assertEqual(CONTROLLER_SCHEMA.read_bytes(), WORKER_SCHEMA.read_bytes())

    def test_every_block_both_sides_use_is_equal_and_present(self) -> None:
        ours, theirs = (json.loads(path.read_text(encoding="utf-8")) for path in (WORKER_SCHEMA, CONTROLLER_SCHEMA))
        for name in set(ours["$defs"]) | set(theirs["$defs"]):
            self.assertEqual(theirs["$defs"].get(name), ours["$defs"].get(name), name)
        for name in BLOCKS:
            self.assertTrue(name in theirs["$defs"], name)

    def test_the_report_cap_may_be_zero_and_never_negative(self) -> None:
        check = validator("reportCapabilities")
        offer = {"project_cache": {"versions": [1], "cache_epoch": EPOCH, "cap_bytes": 0}}
        check.validate(offer)
        offer["project_cache"]["cap_bytes"] = -1
        with self.assertRaises(ValidationError):
            check.validate(offer)

    def test_an_offer_the_worker_negotiates_validates_and_a_bad_epoch_does_not(self) -> None:
        validator("reportCapabilities").validate(ReportWorld.offer(cap=10 ** 9).json()["capabilities"])
        with self.assertRaises(ValidationError):
            validator("reportCapabilities").validate({"project_cache": {"versions": [1], "cache_epoch": "x", "cap_bytes": 1}})

    def test_the_inventory_and_the_full_request_the_worker_sends_validate(self) -> None:
        validator("projectCacheInventory").validate({"version": 1, "projects": []})
        validator("projectCacheInventory").validate({"version": 1, "workspace_mode": "reflink", "projects": [
            {"cache_key": "a" * 32, "repository_id": "repo-1", "object_format": "sha1", "cache_epoch": EPOCH, "bases": ["a" * 40]}]})
        validator("inputsFullRequest").validate({"input_generation": 1, "rebase_request_id": "b" * 32})
        with self.assertRaises(ValidationError):
            validator("inputsFullRequest").validate({"input_generation": 3, "rebase_request_id": "b" * 32})


class EchoedWindow(unittest.TestCase):
    """The worker reads the controller's echo of ``download_window_bytes`` and holds itself to the smaller of that and its own window."""

    def window_for(self, confirm: Any) -> int | None:
        source = StdioSource(b"x", confirm=confirm, credit=stdio.WINDOW_BYTES)
        self.addCleanup(source.close)
        return source.client().download_window

    def test_the_hello_advertises_the_window_the_controller_echoes(self) -> None:
        self.assertEqual(196608, stdio.DOWNLOAD_WINDOW_BYTES)
        self.assertEqual(196608, self.window_for(196608))

    def test_a_smaller_echo_wins(self) -> None:
        self.assertEqual(100000, self.window_for(100000))
        self.assertEqual(1, self.window_for(1))

    def test_a_larger_or_unusable_echo_is_not_trusted_and_the_download_holds_the_whole_pair_budget(self) -> None:
        # (an echo above the worker's own window is not a window the worker asked for: the stream is not limited by it, and the download reserves the whole 1 MiB pair budget)
        for echo in (stdio.DOWNLOAD_WINDOW_BYTES + 1, stdio.WINDOW_BYTES, 0, -1, True, "196608", 1.5, None):
            self.assertIsNone(self.window_for(echo), echo)


class CapZeroEndToEnd(ReportWorld):
    """A report answer that offers the project cache with cap_bytes 0, through ``report_once``, the real store directory and the housekeeping pass."""

    def seed_store(self) -> Path:
        import subprocess
        identity_probe = self.report(self.offer(cap=10 ** 9))      # (the cache is negotiated first: epoch and cap are set)
        self.assertNotIn("project_cache", identity_probe[0])
        identity = self.runner.cache_identity()
        assert identity is not None
        from forgecommand.worker.project_cache import ProjectCache
        cache = ProjectCache(self.config.root, self.config.jobs_dir)
        context = identity.context("repo-1", "sha1")
        store = cache.key_directory(context.key) / "store.git"
        store.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", "--bare", str(store)], check=True, env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"})
        cache.write_meta(context, 1, ["a" * 40])
        return store

    def test_a_cap_of_zero_offer_stops_the_inventory_and_the_next_pass_deletes_the_unpinned_store(self) -> None:
        store = self.seed_store()
        sent = self.report(self.offer(cap=10 ** 9))[0]
        self.assertEqual(1, len(sent["project_cache"]["projects"]), "with a cap the store is advertised")
        self.assertFalse(self.runner.cache_evict_all)
        self.report(self.offer(cap=0))
        self.assertTrue(self.runner.cache_evict_all)
        self.assertIsNone(self.runner.cache_epoch, "no cache is used while the cap is 0")
        self.assertTrue(self.runner.cache_wake.is_set(), "the cache loop is woken at once")
        self.assertTrue(store.is_dir(), "nothing is deleted before the housekeeping pass")
        found = self.runner.cache_maintenance_once()
        self.assertEqual(1, len(found["enforce"]["evicted"]) + len(found["enforce"]["stale_deleted"]))
        self.assertFalse(store.exists())
        self.assertNotIn("project_cache", self.report(self.offer(cap=0))[0], "no inventory is sent while the controller offers a cap of 0")
        self.assertTrue(self.runner.cache_evict_all)

    def test_a_later_offer_with_a_cap_turns_the_eviction_off_and_sets_the_epoch(self) -> None:
        self.report(self.offer(cap=0))
        self.assertTrue(self.runner.cache_evict_all)
        self.report(self.offer(cap=10 ** 9))
        self.assertFalse(self.runner.cache_evict_all)
        self.assertEqual((EPOCH, 10 ** 9), (self.runner.cache_epoch, self.runner.cache_cap_bytes))


if __name__ == "__main__":
    unittest.main()
