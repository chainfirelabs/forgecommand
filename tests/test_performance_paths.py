"""FR-39 and FR-41: cached operator files and schemas, lock discipline on hot paths, batching, and notification delivery."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import time
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import capacity, filecache, profiles
from forgecommand.config import Settings, load_object
from forgecommand.controller import Controller
from forgecommand.errors import ConductorError
from forgecommand.profiles import EffectivePolicy, OperatingPolicyRefusal, effective_policy_for
from forgecommand.states import TaskState
from tests import fast_fixtures, policy_helpers


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()

POLICIES = {"schema_version": "1.0", "version": "t", "profiles": {"p": {"controller_can_push": True}}}


class StatKeyedCacheTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "value.json"
        self.path.write_text("alpha")
        patcher = patch.object(filecache, "_RECENT_NS", -1)  # treat every file as long unchanged
        patcher.start()
        self.addCleanup(patcher.stop)
        self.cache = filecache.StatKeyedCache()
        self.builds = 0

    def build(self) -> str:
        self.builds += 1
        return self.path.read_text()

    def test_an_unchanged_file_is_built_once(self) -> None:
        for _ in range(4):
            self.assertEqual("alpha", self.cache.get(self.path, self.build))
        self.assertEqual(1, self.builds)

    def test_a_same_size_rewrite_is_seen_even_with_the_old_modification_time(self) -> None:
        self.cache.get(self.path, self.build)
        stat = self.path.stat()
        self.path.write_text("omega")
        os.utime(self.path, ns=(stat.st_atime_ns, stat.st_mtime_ns))  # same size, same mtime: only the change time differs
        self.assertEqual("omega", self.cache.get(self.path, self.build))
        self.assertEqual(2, self.builds)

    def test_a_replaced_file_is_seen(self) -> None:
        self.cache.get(self.path, self.build)
        replacement = self.path.with_name("other.json")
        replacement.write_text("bravo")
        os.replace(replacement, self.path)
        self.assertEqual("bravo", self.cache.get(self.path, self.build))

    def test_a_recently_changed_file_is_never_cached(self) -> None:
        with patch.object(filecache, "_RECENT_NS", 3_600_000_000_000):
            for _ in range(3):
                self.cache.get(self.path, self.build)
        self.assertEqual(3, self.builds)

    def test_a_torn_read_is_not_cached(self) -> None:
        def build_while_changing() -> str:
            self.builds += 1
            value = self.path.read_text()
            self.path.write_text("gamma-longer")
            return value
        self.assertEqual("alpha", self.cache.get(self.path, build_while_changing))
        self.assertEqual("gamma-longer", self.cache.get(self.path, self.build))

    def test_a_missing_file_runs_the_loader_and_is_not_cached(self) -> None:
        missing = self.path.with_name("missing.json")
        with self.assertRaises(FileNotFoundError):
            self.cache.get(missing, lambda: missing.read_text())
        missing.write_text("late")
        self.assertEqual("late", self.cache.get(missing, lambda: missing.read_text()))


class ConfigurationCacheTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "controller"
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", self.root / "config")
        patcher = patch.object(filecache, "_RECENT_NS", -1)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_settings_are_parsed_once_for_an_unchanged_file_and_reparsed_after_an_edit(self) -> None:
        real = Settings.from_body.__func__
        calls: list[int] = []

        def counting(cls, root_path, body):
            calls.append(1)
            return real(cls, root_path, body)

        with patch.object(Settings, "from_body", classmethod(counting)):
            first = Settings.from_root(self.root)
            second = Settings.from_root(self.root)
            self.assertEqual(1, len(calls))
            self.assertEqual(first, second)
            path = self.root / "config" / "controller.json"
            body = json.loads(path.read_text())
            body["rollout_mode"] = "CHANGE_REQUEST"
            path.write_text(json.dumps(body))
            self.assertEqual("CHANGE_REQUEST", Settings.from_root(self.root).rollout_mode)
            self.assertEqual(2, len(calls))

    def test_callers_never_share_the_mutable_settings_field(self) -> None:
        first = Settings.from_root(self.root)
        first.environment_review_adapter["poison"] = True
        self.assertNotIn("poison", Settings.from_root(self.root).environment_review_adapter)

    def test_a_broken_settings_file_is_refused_every_time(self) -> None:
        path = self.root / "config" / "controller.json"
        Settings.from_root(self.root)
        path.write_text("{ not json")
        for _ in range(2):
            with self.assertRaisesRegex(Exception, "cannot load controller config"):
                Settings.from_root(self.root)

    def test_load_object_returns_an_independent_copy(self) -> None:
        path = self.root / "config" / "policies.json"
        first = load_object(path)
        first["profiles"].clear()
        self.assertTrue(load_object(path)["profiles"])

    def test_capacity_policy_file_is_validated_once_and_every_edit_is_seen(self) -> None:
        path = self.root / "config" / "capacity-policy.json"
        path.write_text(json.dumps({"schema_version": "1.0", "kind": "CapacityPolicy", "policy_id": "p", "pools": []}))
        real = capacity.validate_policy
        calls: list[int] = []
        with patch.object(capacity, "validate_policy", lambda raw: (calls.append(1), real(raw))[1]):
            first = capacity.load_policy_file(self.root)
            second = capacity.load_policy_file(self.root)
            self.assertEqual(1, len(calls))
            self.assertEqual((first.digest, first.state), (second.digest, second.state))
            second.body["pools"].append("poison")  # a copy: the cached body is untouched
            self.assertEqual([], capacity.load_policy_file(self.root).body["pools"])
            path.write_text("{ broken")
            invalid = capacity.load_policy_file(self.root)
            self.assertEqual("INVALID", invalid.state)
            self.assertEqual("INVALID", capacity.load_policy_file(self.root).state)

    def test_schema_resources_and_validators_are_built_once(self) -> None:
        capacity.dimension_names(); capacity.dimension_names()
        self.assertGreaterEqual(capacity.dimension_names.cache_info().hits, 1)
        self.assertIs(capacity._policy_validator(), capacity._policy_validator())
        self.assertIs(profiles._validator(), profiles._validator())
        self.assertIs(profiles._schema(), profiles._schema())


class ComposedPolicyTests(unittest.TestCase):
    def test_the_digest_of_a_policy_is_computed_once(self) -> None:
        policy = effective_policy_for({**POLICIES, "version": "digest-once"}, "p")
        calls: list[int] = []
        real = EffectivePolicy.to_payload
        with patch.object(EffectivePolicy, "to_payload", lambda self: (calls.append(1), real(self))[1]):
            self.assertEqual(policy.digest, policy.digest)
        self.assertLessEqual(len(calls), 1)

    def test_composition_is_memoised_by_the_policies_digest_and_ignores_key_order(self) -> None:
        body = {"schema_version": "1.0", "version": "memo-1", "profiles": {"a": {"controller_can_push": True}, "b": {"self_merge": False}}}
        reordered = {"profiles": {"b": {"self_merge": False}, "a": {"controller_can_push": True}}, "version": "memo-1", "schema_version": "1.0"}
        first = effective_policy_for(body, "a")
        self.assertIs(first, effective_policy_for(reordered, "a"))
        self.assertIsNot(first, effective_policy_for(body, "b"))
        changed = {**body, "profiles": {"a": {"controller_can_push": False}}}
        self.assertNotEqual(first.digest, effective_policy_for(changed, "a").digest)

    def test_a_refusal_is_never_cached(self) -> None:
        bad = {"schema_version": "1.0", "version": "memo-bad", "profiles": {"a": {"no_such_key": True}}}
        for _ in range(2):
            with self.assertRaises(OperatingPolicyRefusal):
                effective_policy_for(bad, "a")


class ControllerHotPathTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "controller"
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", self.root / "config")
        self.repo = Path(self.temp.name) / "repo"
        subprocess.run(["git", "init", "-q", "-b", "main", self.repo], check=True)
        subprocess.run(["git", "-C", self.repo, "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", self.repo, "config", "user.email", "test@example.invalid"], check=True)
        (self.repo / "README.md").write_text("test\n")
        subprocess.run(["git", "-C", self.repo, "add", "README.md"], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "base"], check=True)
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"]["example/forgecommand"]["local_checkout"] = str(self.repo)
        registry_path.write_text(json.dumps(registry))
        self.controller = Controller.from_root(self.root)

    def add(self, task_id: str, **kwargs) -> None:
        self.controller.add_task(task_id=task_id, repository_id="example/forgecommand", objective="edit", risk_class="LOW", **kwargs)

    def write_lock_is_free(self) -> bool:
        with closing(sqlite3.connect(self.controller.db.path, timeout=0.05, isolation_level=None)) as other:
            try:
                other.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError:
                return False
            other.execute("ROLLBACK")
            return True

    def test_an_unchanged_capacity_policy_does_not_take_the_write_lock(self) -> None:
        self.controller._sync_capacity_policy()
        with patch.object(self.controller.db, "transaction", side_effect=AssertionError("write transaction")):
            self.assertFalse(self.controller._sync_capacity_policy()["recorded"])
        before = len(self.controller.db.query("SELECT 1 FROM capacity_policy_activations"))
        policy_helpers.set_capacity(self.controller.db, {"schema_version": "1.0", "kind": "CapacityPolicy", "policy_id": "changed", "pools": []})     # (a change made through the store records its own activation)
        self.assertEqual(before + 1, len(self.controller.db.query("SELECT 1 FROM capacity_policy_activations")))
        self.assertFalse(self.controller._sync_capacity_policy()["recorded"], "and the controller finds nothing left to record")

    def test_an_idle_configuration_refresh_takes_no_write_transaction_and_still_clears_a_blocked_flag(self) -> None:
        with patch.object(self.controller.db, "transaction", side_effect=AssertionError("write transaction")):
            self.assertTrue(self.controller._refresh_dispatch_configuration())
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('dispatch_configuration_reload_blocked','true','now') "
                               "ON CONFLICT(key) DO UPDATE SET value='true'")
        self.assertTrue(self.controller._refresh_dispatch_configuration())
        self.assertEqual("false", self.controller.db.query("SELECT value FROM controller_metadata WHERE key='dispatch_configuration_reload_blocked'")[0]["value"])

    def test_refresh_ready_decides_every_queued_task_with_one_query_and_keeps_the_rules(self) -> None:
        self.add("root")
        self.add("child", dependencies=["root"])
        self.add("later")
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='QUEUED' WHERE state='READY'")
        queries: list[str] = []
        real = self.controller.db.query

        def counting(sql, parameters=(), **kwargs):
            queries.append(" ".join(sql.split())[:60])
            return real(sql, parameters, **kwargs)

        with patch.object(self.controller.db, "query", counting):
            ready = self.controller.refresh_ready()
        self.assertEqual({"root", "later"}, set(ready))
        self.assertEqual("QUEUED", real("SELECT state FROM tasks WHERE task_id='child'")[0]["state"])
        self.assertEqual(1, sum("FROM tasks t LEFT JOIN repositories" in item or item.startswith("SELECT t.task_id") for item in queries), queries)
        self.assertFalse([item for item in queries if "FROM dependencies d" in item and item.startswith("SELECT d.")], queries)
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE dependencies SET accepted_sha=?, depends_on_task_id='root' WHERE task_id='child'", ("a" * 40,))
            connection.execute("UPDATE tasks SET state='ACCEPTED' WHERE task_id='root'")
        self.assertEqual(["child"], self.controller.refresh_ready())

    def test_a_paused_repository_is_not_made_ready(self) -> None:
        self.add("held")
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='QUEUED' WHERE task_id='held'")
            connection.execute("UPDATE repositories SET paused=1")
        self.assertEqual([], self.controller.refresh_ready())

    def test_create_attempt_probes_the_endpoint_before_it_takes_the_write_lock(self) -> None:
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="herdr-tui")
        self.add("probe-first")
        self.controller.refresh_ready()
        observed: list[bool] = []

        def probe(url, **kwargs) -> bool:
            observed.append(self.write_lock_is_free())
            return True

        with patch("forgecommand.controller.endpoint_healthy", probe):
            packet = self.controller.create_attempt("probe-first")
        self.assertEqual([True], observed, "the endpoint probe ran while another writer could still take the write lock")
        self.assertEqual("probe-first", packet["task_id"])

    def test_an_unhealthy_endpoint_refuses_dispatch_and_creates_no_attempt(self) -> None:
        self.add("unhealthy")
        self.controller.refresh_ready()
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            with self.assertRaisesRegex(ConductorError, "selected inference endpoint is unavailable"):
                self.controller.create_attempt("unhealthy")
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM attempts WHERE task_id='unhealthy'"))

    def test_a_capability_that_became_unavailable_after_the_probe_is_refused_inside_the_transaction(self) -> None:
        self.add("rechecked")
        self.controller.refresh_ready()
        endpoint_id = self.controller.settings.inference_primary_endpoint_id
        selected = SimpleNamespace(capability_id="capability-gone", machine_id="local", evidence={"inference_endpoint_id": endpoint_id})
        with patch.object(self.controller, "_selected_capability_for_task", return_value=selected), patch("forgecommand.controller.endpoint_healthy", return_value=True):
            with self.assertRaisesRegex(ConductorError, "capability-gone is no longer available"):
                self.controller.create_attempt("rechecked")
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM attempts WHERE task_id='rechecked'"))


class NotificationDeliveryTests(unittest.TestCase):
    """FR-41: the cursor is written once per page, before delivery, and delivery is rate limited over a window."""

    def setUp(self) -> None:
        from tests import test_desktop_notifications as base
        self.base = base
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

    def test_bucket_refills_over_the_window(self) -> None:
        from forgecommand.desktop_notifications import BUCKET_CAPACITY, BUCKET_WINDOW_SECONDS, DesktopNotificationPump
        now = [1000.0]
        pump = DesktopNotificationPump(Path(self.temp.name) / "db.sqlite3", Path(self.temp.name) / "state", backend=SimpleNamespace(), clock=lambda: now[0])
        self.assertEqual(BUCKET_CAPACITY, sum(pump._take_token() for _ in range(BUCKET_CAPACITY + 5)))
        self.assertFalse(pump._take_token())
        now[0] += BUCKET_WINDOW_SECONDS / BUCKET_CAPACITY * 2
        self.assertEqual(2, sum(pump._take_token() for _ in range(5)))
        now[0] += BUCKET_WINDOW_SECONDS * 10
        self.assertEqual(BUCKET_CAPACITY, sum(pump._take_token() for _ in range(BUCKET_CAPACITY + 5)))


if __name__ == "__main__":
    unittest.main()
