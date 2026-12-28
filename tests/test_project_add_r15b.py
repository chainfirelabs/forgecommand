"""FC-M2P2-PX1h-2b-R1b: the repairs of review findings S2, S3, S4, S6 and S8 (contract rows F6r15, H7r15, Invariant 1 r15, Q7r15, F5r15).

S2  a done add whose id the registry now lists for another folder is lost (only that add's own owner row goes);
S3  every overlap refused through project.add or the plan read is PATH_OVERLAP, in the contract's words, naming no project and no path (the workstation command keeps its detailed words);
S4  the exact durable effects include the repo-add record and its backup, the repositories rows and one REPOSITORY_REGISTERED audit, and none of them after a refusal;
S6  only a lost or abandoned add's notice can be acknowledged (listing and update use one predicate);
S8  the 60-plans-per-hour count is in the database: a new service over the same database still refuses the 61st, and rows older than an hour are pruned.

Real temporary folders and databases; no network, no live controller, no port.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from forgecommand import project_add as pa
from forgecommand import project_adds
from forgecommand import repo_register as rr
from forgecommand.model_change import ModelChangeRefusal
from forgecommand.intents import IntentInvalid, IntentRateLimited
from tests import fast_fixtures
from tests import test_project_adds_journal as tj
from tests.test_project_add import AddWorld, git
from tests.test_repo_add_confirm import make_checkout

WORDS = ("That folder is, or overlaps, a project that is already registered here. Choose a folder that no project uses, or ask an administrator. Nothing was changed.")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# ----------------------------------------------------------------------------------------------- S2, S6 (the journal)
class OtherPathIsLost(tj.World):
    def test_a_done_row_whose_id_is_listed_at_another_path_is_lost_and_only_its_own_owner_row_goes(self) -> None:
        mine = self.begin("folder")
        pa_done = project_adds.done
        pa_done(self.db, mine, controller_version="v", policy_version="p")
        other = self.begin("folder", repository_id="example/beta")
        pa_done(self.db, other, controller_version="v", policy_version="p")
        self.list_in_registry("example/alpha", self.base / "elsewhere")      # the id now belongs to a different checkout
        self.list_in_registry("example/beta", self.base / "alpha")           # (the other project is healthy: its path is the one the journal recorded)
        results = self.recover()
        self.assertEqual([{"add_id": mine, "from": "done", "to": "lost", "note": "the registry lists the id for another folder"}], results)
        self.assertEqual("lost", self.row(mine)["state"])
        self.assertIn("another folder", self.row(mine)["notice"])
        self.assertEqual("done", self.row(other)["state"])
        self.assertEqual([("example/beta", tj.ACCOUNT, "added")], self.owners(), "only this add's owner row was removed")
        self.assertEqual(["PROJECT_ADDED", "PROJECT_ADDED", "PROJECT_ADD_LOST"], self.events())
        self.assertEqual({"example/alpha": self.base / "elsewhere", "example/beta": self.base / "alpha"}, {key: value.local_checkout for key, value in self.registry.repositories.items()}, "the registry is read, never written")
        self.assertEqual([], self.recover(), "settled: a second start changes nothing")

    def test_a_done_row_listed_at_its_own_path_is_left_alone(self) -> None:
        add_id = self.begin("folder")
        project_adds.done(self.db, add_id, controller_version="v", policy_version="p")
        self.list_in_registry("example/alpha", self.base / "alpha")
        self.assertEqual([], self.recover())
        self.assertEqual(("done", [("example/alpha", tj.ACCOUNT, "added")]), (self.row(add_id)["state"], self.owners()))


class AcknowledgeOnlyLostOrAbandoned(tj.World):
    def make(self, state: str) -> str:
        """A journal row in ``state`` for a project of its own, holding a notice.  Only abandoned and lost get a notice from the journal's own steps; the other four are given one directly, as damage or a later bug would."""
        rid = f"example/{state}"
        kind = "url" if state in ("created", "moved") else "folder"
        add_id = self.begin(kind, repository_id=rid)
        if state in ("created", "moved"):
            dev, ino = self.make_dir(f".{state}.tmp")
            project_adds.created(self.db, add_id, dev=dev, ino=ino)
            if state == "moved":
                project_adds.moved(self.db, add_id, dev=dev, ino=ino)
        elif state == "abandoned":
            project_adds.abandoned(self.db, add_id, reason="stopped", notice="look here", controller_version="v", policy_version="p")
        elif state in ("done", "lost"):
            project_adds.done(self.db, add_id, controller_version="v", policy_version="p")
            if state == "lost":
                project_adds.lost(self.db, add_id, notice="look here", controller_version="v", policy_version="p")
        if state in ("started", "created", "moved", "done"):
            with self.db.transaction() as connection:
                connection.execute("UPDATE project_adds SET notice='look here' WHERE add_id=?", (add_id,))
        self.assertEqual(state, self.row(add_id)["state"])
        return add_id

    def test_each_of_the_six_states(self) -> None:
        cases = {state: self.make(state) for state in ("started", "created", "moved", "done", "abandoned", "lost")}
        listed = {item["add_id"] for item in project_adds.waiting_notices(self.db)}
        with self.db.transaction() as connection:
            seen = {item["add_id"] for item in project_adds.unacknowledged_notices(connection)}
        self.assertEqual({cases["abandoned"], cases["lost"]}, listed, "the listing shows only the two terminal states")
        self.assertEqual(listed, seen)
        for state, add_id in cases.items():
            before = [tuple(row) for row in self.db.query("SELECT * FROM project_adds WHERE add_id=?", (add_id,))]
            audits = len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='PROJECT_ADD_NOTICE_ACKNOWLEDGED'"))
            done = project_adds.acknowledge_notice(self.db, add_id, actor="admin-1", controller_version="v", policy_version="p")
            if state in ("abandoned", "lost"):
                self.assertTrue(done, state)
                self.assertEqual(audits + 1, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='PROJECT_ADD_NOTICE_ACKNOWLEDGED'")))
                self.assertIsNotNone(self.row(add_id)["notice_acked_at"])
                self.assertFalse(project_adds.acknowledge_notice(self.db, add_id, actor="admin-1", controller_version="v", policy_version="p"), "a second acknowledgement is refused")
            else:
                self.assertFalse(done, state)
                self.assertEqual(before, [tuple(row) for row in self.db.query("SELECT * FROM project_adds WHERE add_id=?", (add_id,))], f"{state}: nothing was written")
                self.assertEqual(audits, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='PROJECT_ADD_NOTICE_ACKNOWLEDGED'")), f"{state}: no audit")


class NoticeThroughAdmin(AcknowledgeOnlyLostOrAbandoned):
    def test_the_admin_preview_sees_only_the_states_the_update_accepts(self) -> None:
        from forgecommand.admin_maintenance import AdminMaintenanceSections
        shown = SimpleNamespace(db=self.db)
        for state in ("started", "done", "abandoned", "lost"):
            add_id = self.make(state)
            waiting = AdminMaintenanceSections._waiting(shown, add_id)
            self.assertEqual(state in ("abandoned", "lost"), waiting is not None, state)


# ----------------------------------------------------------------------------------------------- S3
class OverlapIsPrivate(AddWorld):
    def setUp(self) -> None:
        super().setUp()
        self.bo = self.account("Bo", "operator", "session:bo")
        self.assertEqual("SUCCEEDED", self.send()["outcome"])      # Ana adds example/alpha; Bo probes around it
        (self.alpha / "inner").mkdir()
        git(self.alpha / "inner", "init", "-q", "-b", "main")
        self.above = self.projects / "team"
        self.above.mkdir()
        self.deep = make_checkout(self.above, "deep")
        self.assertEqual("SUCCEEDED", self.send(self.params(self.deep, "example/deep"), "example/deep")["outcome"])
        self.nested_above = self.projects / "team"      # a folder that holds a registered project

    def assert_private(self, text: str) -> None:
        self.assertIn("PATH_OVERLAP", text)
        self.assertIn(WORDS, text)
        for secret in ("example/alpha", "example/deep", str(self.alpha), str(self.deep), "alpha", "deep"):
            self.assertNotIn(secret, text.replace("PATH_OVERLAP", ""), secret)

    def overlaps(self) -> dict[str, tuple[Path, str]]:
        managed = self.projects / "managed-parent"
        return {"exact": (self.alpha, "example/other"), "inside": (self.alpha / "inner", "example/inner"), "above": (self.above, "example/above")} | {"managed": (managed, "example/m")}

    def test_exact_inside_and_above_are_the_same_private_refusal_at_the_plan_read(self) -> None:
        for name, (path, target) in {key: value for key, value in self.overlaps().items() if key != "managed"}.items():
            with self.subTest(overlap=name, account="other"):
                with self.assertRaises(IntentInvalid) as caught:
                    pa.read_plan(self.controller.settings, self.db, self.bo["principal"], SimpleNamespace(account={"account_id": self.bo["account_id"], "state": "active", "role": "operator"}),
                                 {"path": str(path), "project_id": target})
                self.assert_private(str(caught.exception))
            with self.subTest(overlap=name, account="owner"):
                with self.assertRaises(ModelChangeRefusal) as caught:
                    pa.build_plan(self.controller.settings, self.db, account_id=self.ana["account_id"], path=str(path), repository_id=target)
                self.assert_private(f"{caught.exception.code}: {caught.exception}")

    def test_exact_inside_and_above_are_the_same_private_refusal_at_the_confirm(self) -> None:
        for name in ("exact", "inside", "above"):
            path, target = self.overlaps()[name]
            with self.subTest(overlap=name):
                text = self.refused("PATH_OVERLAP", {"path": str(path), "plan_digest": "0" * 64}, target=target, principal=self.bo["principal"])
                self.assert_private(text)

    def test_a_managed_folder_overlap_is_the_same_private_refusal(self) -> None:
        managed = self.projects / "managed-one"
        managed.mkdir()
        body = json.loads(self.registry_file.read_text())
        body["repositories"]["local/folder-abc123"] = {**body["repositories"]["example/alpha"], "local_checkout": str(managed)}
        self.registry_file.write_text(json.dumps(body))
        inside = managed / "child"
        inside.mkdir()
        with self.assertRaises(ModelChangeRefusal) as caught:
            pa.build_plan(self.controller.settings, self.db, account_id=self.bo["account_id"], path=str(inside), repository_id="example/child")
        self.assertEqual("PATH_OVERLAP", getattr(caught.exception, "code", None))
        self.assertEqual(WORDS, str(caught.exception))
        self.assertNotIn("folder-abc123", str(caught.exception))

    def test_the_workstation_command_keeps_its_detailed_words(self) -> None:
        with self.assertRaises(ModelChangeRefusal) as caught:
            rr.check_live_path(self.controller.settings, str(self.alpha / "inner"))
        self.assertEqual("PATH_NOT_ALLOWED", getattr(caught.exception, "code", None))
        self.assertIn("example/alpha", str(caught.exception))
        self.assertIn(str(self.alpha), str(caught.exception))


# ----------------------------------------------------------------------------------------------- S4
class RegistrationArtifacts(AddWorld):
    def records(self) -> list[tuple[str, tuple[str, ...]]]:
        directory = Path(self.controller.settings.runtime_dir) / rr.RECORD_DIRECTORY
        if not directory.is_dir():
            return []
        return sorted((item.name, tuple(sorted(child.name for child in item.iterdir()))) for item in directory.iterdir())

    def counts(self, project: str) -> dict[str, Any]:
        return {"records": self.records(), "repositories": [tuple(row) for row in self.db.query("SELECT repository_id FROM repositories WHERE repository_id=?", (project,))],
                "registered": len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='REPOSITORY_REGISTERED' AND repository_id=?", (project,)))}

    def test_a_success_writes_the_record_with_its_backup_the_projection_row_and_one_audit(self) -> None:
        before = self.counts("example/alpha")
        self.assertEqual(([], [], 0), (before["records"], before["repositories"], before["registered"]))
        self.assertEqual("SUCCEEDED", self.send()["outcome"])
        after = self.counts("example/alpha")
        self.assertEqual(1, len(after["records"]))
        name, files = after["records"][0]
        self.assertTrue(name.startswith("repo-add_"))
        self.assertEqual(("record.json", "repositories.json.before"), files)
        record = json.loads((Path(self.controller.settings.runtime_dir) / rr.RECORD_DIRECTORY / name / "record.json").read_text())
        self.assertEqual("published", record["state"])
        self.assertEqual([("example/alpha",)], after["repositories"])
        self.assertEqual(1, after["registered"])

    def test_every_refusal_and_recovery_leaves_none_of_them(self) -> None:
        before = self.durable()
        for params, target in ((self.params(self.alpha, "example/alpha", plan_digest="1" * 64), "example/alpha"), (self.params(self.projects / "absent", "example/absent", plan_digest="1" * 64), "example/absent")):
            result = self.send(params, target)
            self.assertIn("refused", result)
            self.assertEqual(before, self.durable())
        self.assertEqual({"records": [], "repositories": [], "registered": 0}, self.counts("example/alpha"))
        # a start-up recovery of a stopped add adds none of them either
        add_id = project_adds.start(self.db, account_id=self.ana["account_id"], plan_digest="2" * 64, source_kind="folder", repository_id="example/stopped", path=str(self.projects / "stopped"))
        results = project_adds.recover(self.controller.settings, self.db, self.controller.registry)
        self.assertEqual([add_id], [item["add_id"] for item in results])
        self.assertEqual([], self.records())
        self.assertEqual(0, self.counts("example/stopped")["registered"] + len(self.counts("example/stopped")["repositories"]))


# ----------------------------------------------------------------------------------------------- S8
class DurableCounter(AddWorld):
    def ask(self) -> None:
        pa.read_plan(self.controller.settings, self.db, self.ana["principal"], SimpleNamespace(account={"account_id": self.ana["account_id"], "state": "active", "role": "operator"}), {"path": str(self.alpha)})

    def test_sixty_reads_then_a_new_service_over_the_same_database_still_refuses_the_sixty_first(self) -> None:
        for _ in range(pa.MAX_PLANS_PER_HOUR):
            self.ask()
        again = self.new_service_over_the_same_database()
        self.assertFalse(pa.plan_requests_left(again, self.ana["account_id"]))
        with self.assertRaises(IntentRateLimited):
            self.ask()
        self.assertEqual(pa.MAX_PLANS_PER_HOUR, self.db.query("SELECT COUNT(*) FROM project_add_plan_reads")[0][0], "a refused request is not counted")

    def new_service_over_the_same_database(self) -> Any:
        from forgecommand.database import Database
        return Database(self.db.path)

    def test_the_count_is_per_account(self) -> None:
        bo = self.account("Bo", "operator", "session:bo")
        for _ in range(pa.MAX_PLANS_PER_HOUR):
            self.assertTrue(pa.plan_requests_left(self.db, self.ana["account_id"]))
        self.assertFalse(pa.plan_requests_left(self.db, self.ana["account_id"]))
        self.assertTrue(pa.plan_requests_left(self.db, bo["account_id"]))

    def test_rows_older_than_an_hour_are_pruned_on_write_and_free_the_account(self) -> None:
        clock = {"now": 1_000_000.0}
        original = pa.CLOCK
        pa.CLOCK = lambda: clock["now"]
        self.addCleanup(lambda: setattr(pa, "CLOCK", original))
        for _ in range(pa.MAX_PLANS_PER_HOUR):
            self.assertTrue(pa.plan_requests_left(self.db, self.ana["account_id"]))
            clock["now"] += 1.0
        self.assertFalse(pa.plan_requests_left(self.db, self.ana["account_id"]))
        clock["now"] += 3600.0      # the oldest rows are now an hour old, the newest are not
        self.assertTrue(pa.plan_requests_left(self.db, self.ana["account_id"]))
        rows = self.db.query("SELECT COUNT(*) FROM project_add_plan_reads")[0][0]
        self.assertLess(rows, pa.MAX_PLANS_PER_HOUR + 1, "the stale rows were deleted by that write")
        clock["now"] += 7200.0
        self.assertTrue(pa.plan_requests_left(self.db, self.ana["account_id"]))
        self.assertEqual(1, self.db.query("SELECT COUNT(*) FROM project_add_plan_reads")[0][0], "everything older than an hour is gone")

    def stepped_clock(self) -> dict[str, float]:
        clock = {"now": 1_000_000.0}
        original = pa.CLOCK
        pa.CLOCK = lambda: clock["now"]
        self.addCleanup(lambda: setattr(pa, "CLOCK", original))
        return clock

    def test_a_backward_clock_step_keeps_the_future_dated_reads_counted(self) -> None:
        clock = self.stepped_clock()
        account = self.ana["account_id"]
        for _ in range(pa.MAX_PLANS_PER_HOUR):
            self.assertTrue(pa.plan_requests_left(self.db, account))
        clock["now"] -= 7200.0      # the clock goes back two hours: the rows are now in the future
        self.assertFalse(pa.plan_requests_left(self.db, account), "the limit holds until the clock passes them")
        self.assertEqual(pa.MAX_PLANS_PER_HOUR, self.db.query("SELECT COUNT(*) FROM project_add_plan_reads")[0][0], "a full count refuses the insert, so there are never more than 60 rows")
        clock["now"] += 7200.0 + 3601.0
        self.assertTrue(pa.plan_requests_left(self.db, account), "once the clock is an hour past them the account is free")

    def test_a_forward_clock_step_of_more_than_an_hour_frees_the_account(self) -> None:
        clock = self.stepped_clock()
        account = self.ana["account_id"]
        for _ in range(pa.MAX_PLANS_PER_HOUR):
            self.assertTrue(pa.plan_requests_left(self.db, account))
        self.assertFalse(pa.plan_requests_left(self.db, account))
        clock["now"] += 3601.0
        self.assertTrue(pa.plan_requests_left(self.db, account))

    def test_a_row_holds_nothing_but_the_account_and_the_time(self) -> None:
        self.assertEqual(["read_id", "account_id", "read_at"], [row[1] for row in self.db.query("PRAGMA table_info(project_add_plan_reads)")])


if __name__ == "__main__":
    unittest.main()
