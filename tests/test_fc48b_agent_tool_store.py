"""FC-48b: ForgeCommand's own content-addressed copy of the agent tool, and qualification cases that run that copy."""
from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import threading
import unittest
from pathlib import Path

from forgecommand import qualification_run as run, qualification_suite as suite
from forgecommand.config import Settings
from forgecommand.runtime import agent_tool_store as store_module
from forgecommand.runtime.agent_tool_store import AgentToolStore, AgentToolStoreError

from tests import test_qualification_run as base  # noqa: E402

BYTES = b"agent-program-bytes\n" * 1000
SHA = hashlib.sha256(BYTES).hexdigest()


class StoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.state = self.base / "state"
        self.state.mkdir()
        self.install = self.base / "install"
        self.install.mkdir()
        self.source = self.install / "agent"
        self.source.write_bytes(BYTES)
        self.source.chmod(0o755)

    def store(self, **kw) -> AgentToolStore:
        return AgentToolStore(self.state, **kw)

    def copy(self, source: Path | None = None, **kw):
        return self.store(**kw).store(source or self.source, adapter_id="omp-acp", version="v1")

    def test_copy_is_content_addressed_with_a_complete_record_and_private_modes(self) -> None:
        stored = self.copy()
        self.assertEqual(SHA, stored.sha256)
        self.assertEqual(self.state / "agent-tools" / SHA / "agent", stored.program)
        self.assertEqual(BYTES, stored.program.read_bytes())
        self.assertEqual(0o500, stat.S_IMODE(stored.program.stat().st_mode))
        self.assertEqual(0o700, stat.S_IMODE((self.state / "agent-tools").stat().st_mode))
        self.assertEqual(0o700, stat.S_IMODE(stored.directory.stat().st_mode))
        record = json.loads((stored.directory / "COMPLETE.json").read_text())
        self.assertEqual({"schema", "adapter_id", "version", "sha256", "program", "source_path", "stored_at"}, set(record))
        self.assertEqual((SHA, "omp-acp", "v1", str(self.source)), (record["sha256"], record["adapter_id"], record["version"], record["source_path"]))
        self.assertEqual([], [p.name for p in (self.state / "agent-tools").iterdir() if p.name.startswith(".copy")])

    def test_a_present_intact_copy_is_reused(self) -> None:
        first = self.copy()
        before = (first.directory / "COMPLETE.json").read_bytes()
        again = self.copy()
        self.assertEqual(first, again)
        self.assertEqual(before, (first.directory / "COMPLETE.json").read_bytes())

    def test_a_symlinked_source_is_accepted(self) -> None:
        link = self.base / "link"
        link.symlink_to(self.source)
        self.assertEqual(SHA, self.copy(link).sha256)

    def test_a_parent_swapped_to_a_symlink_after_resolution_is_refused(self) -> None:
        elsewhere = self.base / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "agent").write_bytes(b"other program")
        def swap(real: Path) -> None:
            self.source.unlink()
            self.install.rmdir()
            self.install.symlink_to(elsewhere)
        with self.assertRaises(AgentToolStoreError) as caught:
            self.copy(after_resolve=swap)
        self.assertEqual("AGENT_TOOL_SOURCE_CHANGED", caught.exception.code)
        self.assertIn("Next:", str(caught.exception))
        self.assertFalse(any(p.name != ".store.lock" for p in (self.state / "agent-tools").iterdir()))

    def test_a_final_component_swapped_to_a_symlink_is_refused(self) -> None:
        other = self.base / "other"
        other.write_bytes(b"x")
        def swap(real: Path) -> None:
            self.source.unlink()
            self.source.symlink_to(other)
        with self.assertRaises(AgentToolStoreError) as caught:
            self.copy(after_resolve=swap)
        self.assertEqual("AGENT_TOOL_SOURCE_CHANGED", caught.exception.code)

    def test_a_non_regular_source_is_refused(self) -> None:
        for target in (self.install, ):
            with self.assertRaises(AgentToolStoreError) as caught:
                self.copy(target)
            self.assertEqual("AGENT_TOOL_SOURCE_NOT_FILE", caught.exception.code)
        fifo = self.base / "fifo"
        os.mkfifo(fifo)
        with self.assertRaises(AgentToolStoreError) as caught:
            self.store().store(fifo, adapter_id="omp-acp", version="v1")
        self.assertEqual("AGENT_TOOL_SOURCE_NOT_FILE", caught.exception.code)

    def test_a_missing_source_is_unreadable_not_a_crash(self) -> None:
        with self.assertRaises(AgentToolStoreError) as caught:
            self.copy(self.base / "absent")
        self.assertEqual("AGENT_TOOL_UNREADABLE", caught.exception.code)

    def test_a_tampered_stored_copy_is_unusable_and_left_as_found(self) -> None:
        stored = self.copy()
        stored.program.chmod(0o700)
        stored.program.write_bytes(b"tampered")
        with self.assertRaises(AgentToolStoreError) as caught:
            self.store().lookup(SHA)
        self.assertEqual("AGENT_TOOL_COPY_CHANGED", caught.exception.code)
        with self.assertRaises(AgentToolStoreError) as again:
            self.copy()           # storing the same bytes again must not silently repair it
        self.assertEqual("AGENT_TOOL_COPY_CHANGED", again.exception.code)
        self.assertEqual(b"tampered", stored.program.read_bytes())

    def test_a_missing_or_invalid_record_makes_the_copy_unusable(self) -> None:
        stored = self.copy()
        record = stored.directory / "COMPLETE.json"
        record.chmod(0o600)
        for damage in (lambda: record.unlink(), lambda: record.write_text("{not json"), lambda: record.write_text(json.dumps({"schema": "x", "sha256": SHA, "program": "agent"})),
                       lambda: record.write_text(json.dumps({"schema": store_module.RECORD_SCHEMA, "sha256": "0" * 64, "program": "agent"}))):
            damage()
            if record.exists():
                record.chmod(0o600)          # a rewritten record keeps the umask's group bit; FC-48b2 judges that separately
            with self.assertRaises(AgentToolStoreError) as caught:
                self.store().lookup(SHA)
            self.assertEqual("AGENT_TOOL_COPY_INCOMPLETE", caught.exception.code)
        self.assertTrue(stored.program.exists())

    def test_an_absent_copy_is_reported_missing(self) -> None:
        with self.assertRaises(AgentToolStoreError) as caught:
            self.store().lookup("a" * 64)
        self.assertEqual("AGENT_TOOL_COPY_MISSING", caught.exception.code)

    def test_concurrent_copies_under_the_lock_produce_one_intact_copy(self) -> None:
        results: list = []
        errors: list = []
        def work() -> None:
            try:
                results.append(self.copy())
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)
        threads = [threading.Thread(target=work) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual([], errors)
        self.assertEqual({SHA}, {item.sha256 for item in results})
        names = sorted(p.name for p in (self.state / "agent-tools").iterdir())
        self.assertEqual(sorted([SHA, ".store.lock"]), names)
        self.assertEqual(SHA, self.store().lookup(SHA).sha256)

    def test_a_busy_lock_past_the_deadline_is_refused(self) -> None:
        import fcntl
        self.copy()
        fd = os.open(self.state / "agent-tools" / ".store.lock", os.O_RDWR)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        ticks = iter(range(0, 1000, 100))
        with self.assertRaises(AgentToolStoreError) as caught:
            self.copy(clock=lambda: float(next(ticks)), sleep=lambda _s: None, lock_wait=50)
        self.assertEqual("AGENT_TOOL_STORE_BUSY", caught.exception.code)


class QualificationStoreTests(base.RunWorld):
    """S2: the record names the stored copy and the cases launch the stored path even when the source is replaced afterwards."""

    def test_the_record_names_the_stored_copy_and_cases_run_its_path_after_the_source_is_replaced(self) -> None:
        source = Path(self.temp.name) / "install" / "agent"
        source.parent.mkdir()
        source.write_bytes(BYTES)
        source.chmod(0o755)
        self.write_config(lambda body: (body["omp_execution"].update(transport="acp"), body.update(omp_executable=str(source))))
        self.settings = Settings.from_root(self.root)
        self.import_fleet()
        seams = self.seams(agent_digest=None)
        pre = run.preflight(self.request(), seams)
        stored = self.root / "agent-tools" / SHA / "agent"
        self.assertEqual({"adapter_id": "omp-acp", "version": "example-agent/1.0", "sha256": SHA}, pre.agent_tool)
        self.assertEqual(str(stored), pre.agent_tool_path)
        source.write_bytes(b"a different program with the same version")     # replaced after the copy
        world, _repository, _repository_id, _notes = run.prepare_case_world(pre, suite.case_for_role("implementation"), Path(self.temp.name) / "case")
        self.assertEqual(str(stored), world.omp_executable)
        self.assertEqual(SHA, pre.agent_tool["sha256"])
        self.assertEqual(SHA, hashlib.sha256(stored.read_bytes()).hexdigest())

    def test_a_source_that_changes_between_the_version_read_and_the_copy_is_refused(self) -> None:
        source = Path(self.temp.name) / "agent"
        source.write_bytes(BYTES)
        self.write_config(lambda body: (body["omp_execution"].update(transport="acp"), body.update(omp_executable=str(source))))
        self.settings = Settings.from_root(self.root)
        self.import_fleet()
        versions = iter(["example-agent/1.0", "example-agent/2.0"])
        with self.assertRaises(run.QualificationRefusal) as caught:
            run.preflight(self.request(), self.seams(agent_digest=None, agent_version=lambda path: next(versions)))
        self.assertIn(caught.exception.code, {"AGENT_TOOL_SOURCE_CHANGED", "AGENT_VERSION_MISMATCH"})

    def test_a_second_preflight_of_stored_bytes_writes_nothing(self) -> None:
        """FC-48b2: a run whose bytes are already stored makes no temporary copy (any entry made or removed would move the store's mtime)."""
        source = Path(self.temp.name) / "agent"
        source.write_bytes(BYTES)
        self.write_config(lambda body: (body["omp_execution"].update(transport="acp"), body.update(omp_executable=str(source))))
        self.settings = Settings.from_root(self.root)
        self.import_fleet()
        first = run.preflight(self.request(), self.seams(agent_digest=None))
        store_root = self.root / "agent-tools"
        os.utime(store_root, ns=(10**18, 10**18))
        again = run.preflight(self.request(), self.seams(agent_digest=None))
        self.assertEqual(10**18, store_root.stat().st_mtime_ns)
        self.assertEqual((first.agent_tool, first.agent_tool_path), (again.agent_tool, again.agent_tool_path))
        self.assertEqual({".store.lock", SHA}, {p.name for p in store_root.iterdir()})


class PrivateStoreTests(unittest.TestCase):
    """FC-48b2: a copy someone other than the service user could change is refused by lookup and left exactly as found."""

    setUp = StoreTests.setUp
    store = StoreTests.store
    copy = StoreTests.copy

    def assert_unsafe(self) -> AgentToolStoreError:
        with self.assertRaises(AgentToolStoreError) as caught:
            self.store().lookup(SHA)
        self.assertEqual("AGENT_TOOL_COPY_CHANGED", caught.exception.code)
        self.assertIn("could be changed by someone other than the service user", str(caught.exception))
        return caught.exception

    def test_a_group_writable_program_is_refused_and_left_as_found(self) -> None:
        stored = self.copy()
        stored.program.chmod(0o520)
        self.assertIn("the stored program can be written by group or others (mode 520)", str(self.assert_unsafe()))
        self.assertEqual(BYTES, stored.program.read_bytes())
        self.assertEqual(0o520, stat.S_IMODE(stored.program.stat().st_mode))

    def test_an_other_writable_record_is_refused(self) -> None:
        stored = self.copy()
        (stored.directory / "COMPLETE.json").chmod(0o402)
        self.assertIn("its COMPLETE.json can be written", str(self.assert_unsafe()))

    def test_a_group_writable_copy_directory_is_refused(self) -> None:
        stored = self.copy()
        stored.directory.chmod(0o770)
        self.addCleanup(stored.directory.chmod, 0o700)
        self.assertIn("its directory can be written", str(self.assert_unsafe()))

    def test_a_group_writable_store_is_refused_even_for_an_intact_copy(self) -> None:
        self.copy()
        (self.state / "agent-tools").chmod(0o770)
        self.assertIn("the store can be written", str(self.assert_unsafe()))

    def test_store_reuse_refuses_an_unsafe_existing_copy_instead_of_running_it(self) -> None:
        stored = self.copy()
        stored.program.chmod(0o502)
        with self.assertRaises(AgentToolStoreError) as caught:
            self.copy()
        self.assertEqual("AGENT_TOOL_COPY_CHANGED", caught.exception.code)

    def test_a_private_copy_readable_by_others_still_passes(self) -> None:
        stored = self.copy()
        stored.program.chmod(0o555)          # readable and runnable by others is fine; only writing is refused
        self.assertEqual(stored, self.store().lookup(SHA))

    def test_reusing_stored_bytes_writes_nothing_into_the_store(self) -> None:
        first = self.copy()
        store_root = self.state / "agent-tools"
        os.utime(store_root, ns=(10**18, 10**18))          # a temporary copy made and removed would move this
        self.assertEqual(first, self.copy())
        self.assertEqual(10**18, store_root.stat().st_mtime_ns)
        self.assertEqual({".store.lock", SHA}, {p.name for p in store_root.iterdir()})


if __name__ == "__main__":
    unittest.main()
