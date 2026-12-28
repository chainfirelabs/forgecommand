"""FC-PX-7 W1: ``admin.runners.clean`` and ``admin.work_projects.backfill_group_links`` are admin intents with a preview (the command's dry run) and an apply.

Scratch roots only, no network, no live controller.  Each group names what it guards.
"""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from tests import fast_fixtures
from tests import test_group_follow_backfill as backfill_tests
from tests import test_runner_cleanup as runner_tests
from tests.admin_world import AdminWorld
from tests.group_world import GROUP
from tests.intent_world import REPOSITORY
from tests.account_world import SECOND

RUNNERS, LINKS = "admin.runners.clean", "admin.work_projects.backfill_group_links"
TARGET = {RUNNERS: "runners", LINKS: "work_projects"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class MaintenanceGating(AdminWorld):
    """Who may preview and apply, and that no path or destination is accepted."""

    def setUp(self) -> None:
        super().setUp()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        runtime = Path(directory.name) / "runtime"
        runtime.mkdir()
        self.service.admin.machine_controller = lambda: SimpleNamespace(settings=SimpleNamespace(runtime_dir=runtime, database=Path(directory.name) / "none.db"))

    def apply(self, device: str, intent: str, params: dict | None = None, key: str = "m-1") -> tuple[int, dict]:
        envelope = self.service.new_envelope(intent, TARGET[intent], params or {}, idempotency_key=key)
        status, _headers, body = self.post(envelope, self.people[device])
        return status, body

    def test_a_non_admin_is_refused_preview_and_apply(self) -> None:
        for intent in (RUNNERS, LINKS):
            with self.subTest(intent=intent):
                self.assertEqual(403, self.preview("team-phone", intent, TARGET[intent])[0])
                self.assertEqual(403, self.apply("team-phone", intent)[0])
                self.assertEqual(403, self.preview("alex-reader", intent, TARGET[intent])[0])

    def test_an_admin_without_a_session_is_refused_preview_and_apply(self) -> None:
        for intent in (RUNNERS, LINKS):
            with self.subTest(intent=intent):
                status, body = self.preview("alex-phone", intent, TARGET[intent])
                self.assertEqual(403, status, body)
                status, body = self.apply("alex-phone", intent, key="nosession-" + intent)
                self.assertEqual(403, status, body)

    def test_a_path_or_destination_in_the_payload_is_refused(self) -> None:
        self.assertEqual(200, self.start_session()[0])
        for intent in (RUNNERS, LINKS):
            for key in ("path", "dest", "only", "namespaces"):
                with self.subTest(intent=intent, key=key):
                    self.assertEqual(400, self.preview("alex-phone", intent, TARGET[intent], {key: "/etc"})[0])
                    status, _body = self.apply("alex-phone", intent, {key: "/etc"}, key=f"p-{intent}-{key}")
                    self.assertEqual(400, status)
            self.assertEqual(400, self.preview("alex-phone", intent, "somewhere-else")[0])

    def test_an_admin_with_a_session_can_preview_and_apply_and_the_audit_names_counts_and_names_only(self) -> None:
        self.assertEqual(200, self.start_session()[0])
        for intent in (RUNNERS, LINKS):
            status, shown = self.preview("alex-phone", intent, TARGET[intent])
            self.assertEqual(200, status, shown)
            self.assertIsNone(shown["preview"]["blocked"])
            body = self.must("alex-phone", intent, TARGET[intent])
            self.assertIn("words", body["result"])
        rows = self.db.query("SELECT details_json FROM audit_events WHERE event_type='RUNNER_FOLDERS_CLEANED'")
        self.assertEqual(1, len(rows))
        self.assertNotIn("/", rows[0][0].replace("\\/", ""), "no path is recorded")


class RunnersCleanFromTheAdminPage(runner_tests.RunnerWorld):
    """The sweep over real runner folders in a scratch runtime: a preview removes nothing, an apply removes only a provably gone one."""

    def setUp(self) -> None:
        super().setUp()
        from forgecommand.admin import AdminService
        self.admin = AdminService.__new__(AdminService)
        self.admin.machine_controller = lambda: SimpleNamespace(settings=self.settings)
        self.audited: list[dict] = []
        self.admin.db = SimpleNamespace(transaction=_Transaction, audit=lambda connection, **kw: self.audited.append(kw["details"]))
        self.who = SimpleNamespace(principal_id="alex-phone")

    def test_the_preview_changes_nothing_and_names_the_dead_folder(self) -> None:
        dead = self.make("runner-dead")
        shown = self.admin._p_runners("runners", {}, self.who)  # noqa: SLF001 - the test reaches into the code it tests
        self.assertTrue(dead.exists(), "a preview removes nothing")
        self.assertTrue(any("runner-dead" in line for line in shown["changes"]), shown)
        self.assertEqual({"would_remove": ["runner-dead"]}, self.admin._f_runners("runners", {}))  # noqa: SLF001 - the test reaches into the code it tests
        self.assertEqual([], self.audited)

    def test_the_apply_removes_only_a_proven_gone_folder_and_keeps_a_live_one(self) -> None:
        dead = self.make("runner-dead")
        child = self.spawn()
        identity = runner_tests.process_identity(child.pid)
        live = self.make("runner-live", identity=(identity.pid, identity.boot_id, identity.start_ticks))
        result = self.admin._x_runners(self.who, "runners", {})  # noqa: SLF001 - the test reaches into the code it tests
        self.assertEqual(["runner-dead"], result["removed"])
        self.assertEqual(["runner-live"], result["kept"])
        self.assertFalse(dead.exists())
        self.assertTrue(live.exists())
        self.assertNotIn(str(self.base), repr(result), "no folder path is returned")
        self.assertEqual([{"removed_count": 1, "kept_count": 1, "removed": ["runner-dead"], "kept": ["runner-live"], "bytes_freed": result["bytes_freed"]}], self.audited)
        self.assertTrue(result["audit_recorded"])
        self.assertNotIn("audit record", result["words"])

    def test_an_audit_write_failure_after_the_sweep_is_reported_and_the_outcome_kept(self) -> None:
        dead = self.make("runner-dead")

        def broken_audit(connection: object, **kw: object) -> None:
            raise sqlite3.OperationalError("database is locked")
        self.admin.db = SimpleNamespace(transaction=_Transaction, audit=broken_audit)
        with self.assertLogs("forgecommand.admin_maintenance", level="WARNING"):
            result = self.admin._x_runners(self.who, "runners", {})  # noqa: SLF001 - the test reaches into the code it tests
        self.assertFalse(dead.exists(), "the sweep is not undone")
        self.assertEqual(["runner-dead"], result["removed"])
        self.assertFalse(result["audit_recorded"])
        self.assertIn("could not write its audit record", result["words"])
        self.assertIn("OperationalError", result["words"])
        self.assertIn("stays removed", result["words"])

    def test_an_unproven_folder_is_kept(self) -> None:
        odd = self.make("runner-odd", record=False)
        result = self.admin._x_runners(self.who, "runners", {})  # noqa: SLF001 - the test reaches into the code it tests
        self.assertEqual([], result["removed"])
        self.assertTrue(odd.exists())


class _Transaction:
    def __enter__(self) -> object:
        return object()

    def __exit__(self, *_exc: object) -> None:
        return None


class BackfillFromTheAdminPage(backfill_tests.BackfillWorld):
    """The command's own function behind the intent: a preview writes nothing, an apply adds links and never unlinks."""

    def setUp(self) -> None:
        super().setUp()
        self.admin = self.service.admin
        self.admin.machine_controller = self.service._controller  # noqa: SLF001 - the test reaches into the code it tests
        self.who = SimpleNamespace(principal_id="alex-phone")

    def test_the_preview_changes_nothing(self) -> None:
        project = self.legacy()
        before = self.counts()
        shown = self.admin._p_backfill("work_projects", {}, self.who)  # noqa: SLF001 - the test reaches into the code it tests
        self.assertEqual(before, self.counts())
        self.assertTrue(any(project in line and REPOSITORY in line for line in shown["changes"]), shown)
        self.assertEqual([], self.groups_rows(project))
        self.assertEqual([(project, sorted([REPOSITORY, SECOND]))], self.admin._f_backfill("work_projects", {})["would_mark"])  # noqa: SLF001 - the test reaches into the code it tests

    def test_the_apply_adds_the_groups_links_and_never_unlinks(self) -> None:
        project = self.legacy()
        self.link_row(project, SECOND, "UNLINKED", "selected", "alice-phone")
        links_before = self.links(project)
        result = self.admin._x_backfill(self.who, "work_projects", {})  # noqa: SLF001 - the test reaches into the code it tests
        self.assertEqual(1, result["marked"])
        self.assertTrue(self.groups_rows(project))
        self.assertEqual(links_before, self.links(project), "the set of current links is the same")
        self.assertFalse([row for row in self.link_rows(project) if row[1] == "UNLINKED" and row[3] == f"group:{GROUP}"])
        again = self.admin._x_backfill(self.who, "work_projects", {})  # noqa: SLF001 - the test reaches into the code it tests
        self.assertEqual(0, again["marked"], "a second apply finds nothing to do")


if __name__ == "__main__":
    unittest.main()
