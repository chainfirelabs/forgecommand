"""Stage 17b.3a (D-028, D-041): the policies, the retry rules and the capacity pools are the controller's own versioned documents.

The first start after an upgrade imports the files exactly as version 1 (audited); a change is version N+1 based on N; a stale ``based_on`` and an invalid document are refused and
never stored; new work uses the new version with no restart while a past attempt keeps its recorded digest; the history says who, when and why and never shows a check's program.
"""
from __future__ import annotations

import copy
import json
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand import policy_store as store_module
from forgecommand.config import Settings
from forgecommand.controller import Controller
from forgecommand.errors import ConfigurationError
from forgecommand.policy_store import CAPACITY, POLICIES, RETRY, PolicyInvalid, PolicyOutdated, PolicyStore, PolicyStoreError, read_current
from forgecommand.profiles import effective_policy_for
from tests import fast_fixtures
from tests.intent_world import REPOSITORY, IntentWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class FirstStartTests(IntentWorld):
    def test_the_files_are_imported_exactly_as_version_one_and_audited(self) -> None:
        shipped = json.loads((self.root / "config" / "policies.json").read_text())
        retry = json.loads((self.root / "config" / "retry-policy.json").read_text())
        store = PolicyStore(self.db)
        self.assertEqual({POLICIES: 1, RETRY: 1, CAPACITY: 1}, store.heads())
        policies = store.current(POLICIES)
        self.assertEqual((shipped, "first-start", "controller"), (policies.document, policies.source, policies.changed_by))
        self.assertEqual(retry, store.current(RETRY).document)
        self.assertEqual("default", store.current(CAPACITY).document["policy_id"])
        self.assertEqual([], store.current(CAPACITY).document["pools"])
        events = [json.loads(row["details_json"]) for row in self.audit("POLICY_VERSION_RECORDED")]
        self.assertEqual({POLICIES, RETRY, CAPACITY}, {item["document"] for item in events})
        self.assertTrue(all(item["version"] == 1 and item["source"] == "first-start" for item in events))
        self.assertIn("imported from config/policies.json as it was", store.current(POLICIES).reason)

    def test_the_first_version_of_a_document_with_no_file_says_it_is_the_built_in_default(self) -> None:
        """Stage 17b.3b backlog item: version 1 of the capacity pools came from the built-in default when there was no file, and the history line must not say it was imported from the file."""
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "controller"
            fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", root / "config")
            (root / "config" / "capacity-policy.json").unlink()
            fresh = Controller.from_root(root)
            history = PolicyStore(fresh.db).history(CAPACITY, 5)
            self.assertEqual(["The first version: the built-in default (there was no file to import)."], history[0]["changes"])
        self.assertEqual(["The first version: imported from the file as it was."], PolicyStore(self.db).history(CAPACITY, 5)[0]["changes"], "a document that really came from a file still says so")

    def test_a_second_start_imports_nothing_more(self) -> None:
        before = self.db.query("SELECT COUNT(*) FROM policy_document_versions")[0][0]
        Controller.from_root(self.root)
        self.assertEqual(before, self.db.query("SELECT COUNT(*) FROM policy_document_versions")[0][0])
        self.assertEqual(before, len(self.audit("POLICY_VERSION_RECORDED")))

    def test_editing_the_files_later_changes_nothing_in_the_controller(self) -> None:
        path = self.root / "config" / "policies.json"
        body = json.loads(path.read_text())
        body["profiles"]["orchestrator_core"]["human_approval"] = False
        path.write_text(json.dumps(body))
        reopened = Controller.from_root(self.root)
        self.assertTrue(reopened.policy_body["profiles"]["orchestrator_core"]["human_approval"], "the controller's version is the source of truth; the file is for import")
        self.assertEqual(1, reopened.current_policy_versions()[POLICIES])

    def test_a_file_with_a_profile_that_cannot_be_used_is_still_imported_as_it_was_and_the_audit_names_the_problem(self) -> None:
        # nothing widens and nothing stops working that worked: the profile is refused where it is used, exactly as before the upgrade
        import shutil
        from pathlib import Path
        root = Path(self.temp.name) / "second"
        shutil.copytree(self.root, root, ignore=shutil.ignore_patterns("state"))
        for name in ("controller.sqlite3",):
            for found in root.rglob(name + "*"):
                found.unlink()
        path = root / "config" / "policies.json"
        body = json.loads(path.read_text())
        body["profiles"]["broken"] = {"workers_can_push": "yes"}
        path.write_text(json.dumps(body))
        controller = Controller.from_root(root)
        self.assertIn("broken", controller.policy_body["profiles"])
        details = json.loads(controller.db.query("SELECT details_json FROM audit_events WHERE event_type='POLICY_VERSION_RECORDED' ORDER BY audit_id LIMIT 1")[0][0])
        self.assertTrue(details["problems"])
        self.assertIn("broken", " ".join(details["problems"]))

    def test_a_missing_or_unsupported_policy_file_still_stops_the_first_start_as_before(self) -> None:
        import shutil
        from pathlib import Path
        root = Path(self.temp.name) / "third"
        shutil.copytree(self.root, root)
        for found in list(root.rglob("controller.sqlite3*")):
            found.unlink()
        (root / "config" / "policies.json").write_text(json.dumps({"schema_version": "9.9", "profiles": {}}))
        with self.assertRaises(ConfigurationError):
            Controller.from_root(root)


class ChangeTests(IntentWorld):
    def edited(self, **flags):
        document = copy.deepcopy(self.controller.policy_body)
        document["profiles"]["orchestrator_core"].update(flags)
        return document

    def test_a_change_is_the_next_version_based_on_the_one_before(self) -> None:
        store = PolicyStore(self.db)
        done = store.change(POLICIES, self.edited(human_approval=False), based_on=1, source="workstation", actor="local:1000", reason="test the change")
        self.assertEqual((2, 1, False), (done["version"], done["was_version"], done["unchanged"]))
        now = store.current(POLICIES)
        self.assertEqual((2, 1, "workstation", "local:1000", "test the change"), (now.version, now.based_on, now.source, now.changed_by, now.reason))
        self.assertEqual(["Profile orchestrator_core: human_approval on → off."], done["changes"])
        self.assertEqual(1, store.history(POLICIES, 5)[1]["version"])

    def test_a_stale_based_on_is_refused_and_nothing_is_stored(self) -> None:
        store = PolicyStore(self.db)
        store.change(POLICIES, self.edited(human_approval=False), based_on=1, source="workstation", actor="a", reason="first")
        with self.assertRaisesRegex(PolicyOutdated, "changed since you looked"):
            store.change(POLICIES, self.edited(restricted_parallelism=False), based_on=1, source="workstation", actor="a", reason="second")
        self.assertEqual(2, store.head(POLICIES))
        self.assertEqual({"human_approval": False}, {key: store.current(POLICIES).document["profiles"]["orchestrator_core"][key] for key in ("human_approval",)})

    def test_an_unchanged_document_stores_nothing(self) -> None:
        store = PolicyStore(self.db)
        done = store.change(POLICIES, copy.deepcopy(self.controller.policy_body), based_on=1, source="workstation", actor="a", reason="same")
        self.assertTrue(done["unchanged"])
        self.assertEqual(1, store.head(POLICIES))

    def test_an_invalid_document_is_never_stored_and_never_applied(self) -> None:
        store = PolicyStore(self.db)
        bad_documents = {
            "unknown flag": self.edited(self_deploys=True),
            "wrong type": self.edited(human_approval="yes"),
            "dangling operating profile": self.edited(operating_profile="missing-v1"),
            "unsupported schema": {**self.controller.policy_body, "schema_version": "2.0"},
            "unknown top-level key": {**self.controller.policy_body, "surprise": 1},
            "not an object": [],
        }
        for label, document in bad_documents.items():
            with self.subTest(label), self.assertRaises(PolicyInvalid) as caught:
                store.change(POLICIES, document, based_on=1, source="workstation", actor="a", reason="bad")
            self.assertIn("never stored", str(caught.exception))
            self.assertIn("forgecommand policy import policies.json", str(caught.exception))
        self.assertEqual(1, store.head(POLICIES))
        self.assertEqual(1, self.controller.current_policy_versions()[POLICIES])
        with self.assertRaises(PolicyInvalid):
            store.change(RETRY, {**self.controller.retry_policy_body, "rules": {"TIMEOUT": {"action": "RETRY", "max_retries": 1}}}, based_on=1, source="workstation", actor="a", reason="x")
        with self.assertRaises(PolicyInvalid):
            store.change(CAPACITY, {"schema_version": "1.0", "kind": "CapacityPolicy", "policy_id": "x", "pools": [{"pool_id": "p", "selector": {}, "group_by": [], "limit": -1, "on_unknown": "refuse"}]},
                         based_on=1, source="workstation", actor="a", reason="x")

    def test_the_new_version_is_used_by_new_work_with_no_restart_and_a_past_attempt_keeps_its_digest(self) -> None:
        before = effective_policy_for(self.controller.policy_body, "orchestrator_core")
        with self.db.transaction() as connection:
            self.controller._record_effective_policy(connection, before)
            connection.execute("UPDATE attempts SET effective_policy_digest=? WHERE 0", (before.digest,))
        PolicyStore(self.db).change(POLICIES, self.edited(human_approval=False), based_on=1, source="workstation", actor="a", reason="loosen")
        after = effective_policy_for(self.controller.policy_body, "orchestrator_core")       # the running controller object, not a new one
        self.assertNotEqual(before.digest, after.digest)
        self.assertFalse(after.flags["human_approval"])
        with self.db.transaction() as connection:
            self.assertEqual(before.digest, self.controller._load_recorded_effective_policy(connection, before.digest).digest, "the ledger still holds what the past decision was made under")
            composed = self.controller._compose_repository_policy(connection, REPOSITORY)
        self.assertEqual(effective_policy_for(self.controller.policy_body, self.controller.registry.get(REPOSITORY).policy_profile).digest, composed.digest)

    def test_the_policy_profiles_projection_follows_the_new_version(self) -> None:
        PolicyStore(self.db).change(POLICIES, self.edited(human_approval=False), based_on=1, source="workstation", actor="a", reason="loosen")
        row = self.db.query("SELECT version,body_json FROM policy_profiles WHERE policy_id='orchestrator_core'")[0]
        self.assertEqual(self.controller.policy_body["version"], row["version"])
        self.assertFalse(json.loads(row["body_json"])["human_approval"])
        self.assertEqual(self.controller.policy.version, self.db.query("SELECT value FROM controller_metadata WHERE key='policy_version'")[0][0])

    def test_a_stored_version_that_does_not_match_its_digest_fails_closed(self) -> None:
        row = list(self.db.query(f"SELECT {store_module.COLUMNS} FROM policy_document_versions WHERE doc_key='policies'")[0])
        row[2] = row[2].replace("orchestrator_core", "tampered")
        with self.assertRaisesRegex(PolicyStoreError, "cannot be trusted"):
            store_module._row_current(row)
        with closing(sqlite3.connect(self.db.path)) as connection:      # a database whose guard was removed does not even open
            connection.execute("DROP TRIGGER policy_document_versions_immutable_update")
            connection.commit()
        with self.assertRaisesRegex(ConfigurationError, "immutable triggers are incomplete"):
            self.db.query("SELECT 1")

    def test_every_version_row_is_immutable(self) -> None:
        with closing(sqlite3.connect(self.db.path)) as connection:
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("UPDATE policy_document_versions SET reason='x'")
            with self.assertRaisesRegex(sqlite3.DatabaseError, "immutable ledger row"):
                connection.execute("DELETE FROM policy_document_versions")


class HistoryTests(IntentWorld):
    def test_the_history_says_who_when_why_and_what_and_never_shows_a_checks_program(self) -> None:
        store = PolicyStore(self.db)
        document = copy.deepcopy(self.controller.policy_body)
        document["profiles"]["orchestrator_core"]["human_approval"] = False
        store.change(POLICIES, document, based_on=1, source="admin-page", actor="alex-phone", reason="changed on the admin page")
        document = copy.deepcopy(store.current(POLICIES).document)
        document["check_catalog"]["checks"]["example/new-check"] = {"argv": ["/usr/bin/example-secret-program", "--token=hunter2"]}
        store.change(POLICIES, document, based_on=2, source="workstation", actor="local:1000", reason="a new check")
        history = store.history(POLICIES, 10)
        self.assertEqual([3, 2, 1], [item["version"] for item in history])
        self.assertEqual(("alex-phone", "admin-page", "changed on the admin page"), (history[1]["changed_by"], history[1]["source"], history[1]["reason"]))
        self.assertEqual(["Profile orchestrator_core: human_approval on → off."], history[1]["changes"])
        self.assertIn("The check catalog changed (added: example/new-check)", history[0]["changes"][0])
        everything = json.dumps(history) + json.dumps([dict(row) for row in self.db.query("SELECT details_json FROM audit_events WHERE event_type='POLICY_VERSION_RECORDED'")])
        self.assertNotIn("example-secret-program", everything)
        self.assertNotIn("hunter2", everything)
        self.assertNotIn("/bin/true", everything)

    def test_the_history_is_bounded(self) -> None:
        store = PolicyStore(self.db)
        self.assertEqual(1, len(store.history(POLICIES, 1)))
        self.assertLessEqual(len(store.history(POLICIES, 10_000)), store_module.MAX_HISTORY)


class ReadCurrentTests(IntentWorld):
    def test_the_accessor_returns_the_controllers_version_and_falls_back_to_the_file_only_when_nothing_is_stored(self) -> None:
        settings = Settings.from_root(self.root)
        document = copy.deepcopy(self.controller.policy_body)
        document["profiles"]["orchestrator_core"]["human_approval"] = False
        PolicyStore(self.db).change(POLICIES, document, based_on=1, source="workstation", actor="a", reason="loosen")
        found = read_current(settings, POLICIES)
        self.assertEqual(("controller", 2, False), (found.origin, found.version, found.document["profiles"]["orchestrator_core"]["human_approval"]))
        self.assertTrue(json.loads((self.root / "config" / "policies.json").read_text())["profiles"]["orchestrator_core"]["human_approval"], "the file was not touched")
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("PRAGMA user_version=53")           # a database from before this release holds no documents: the file is what the first start would import
            connection.commit()
        fallback = read_current(settings, POLICIES)
        self.assertEqual(("file", 0), (fallback.origin, fallback.version))

    def test_no_database_means_the_file(self) -> None:
        import shutil
        from pathlib import Path
        root = Path(self.temp.name) / "fresh"
        shutil.copytree(self.root / "config", root / "config")
        found = read_current(Settings.from_root(root), CAPACITY)
        self.assertEqual(("file", "default"), (found.origin, found.document["policy_id"]))


class BackupAndRestoreTests(IntentWorld):
    CLOUD_ALLOWED = False

    def test_the_database_copy_holds_the_versions_and_a_restore_uses_them_not_the_files(self) -> None:
        from forgecommand import backups
        from forgecommand.groups import Groups
        from forgecommand.policy_admin import VIA_WORKSTATION, PolicyAdmin
        admin = PolicyAdmin(self.db)
        admin.apply("set_flag", "orchestrator_core", {"based_on": 1, "flag": "restricted_parallelism", "value": False}, via=VIA_WORKSTATION, actor="local:1000", reason="before the backup")
        admin.apply("set_profile", REPOSITORY, {"based_on": 2, "profile": "personal_private"}, via=VIA_WORKSTATION, actor="local:1000", reason="before the backup")
        Groups(self.db).create("example-group", "Example group", actor="alex")
        Groups(self.db).set_members("example-group", [REPOSITORY], add=True, actor="alex")
        settings = Settings.from_root(self.root)
        made = backups.create_backup(settings, include_config=True, dest_dir=Path(self.temp.name) / "out")
        manifest = json.loads((Path(made["backup"]) / "manifest.json").read_text())
        self.assertIn("config/policies.json", [item["path"] for item in manifest["files"]], "the files stay in the backup's configuration set, for import")
        target = Path(self.temp.name) / "restored"
        plan = backups.restore_plan(made["backup"], target, local_root=self.root)
        backups.restore_apply(made["backup"], target, confirm=plan["plan_digest"], local_root=self.root)
        path = Path(Settings.from_root(target).database)
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as connection:
            self.assertEqual([("policies", 2), ("retry", 1), ("capacity", 1)], [tuple(row) for row in connection.execute("SELECT doc_key,MAX(version) FROM policy_document_versions GROUP BY doc_key ORDER BY doc_key='policies' DESC, doc_key='retry' DESC")])
            self.assertEqual([(REPOSITORY, "personal_private")], [tuple(row) for row in connection.execute("SELECT repository_id,profile FROM repository_profile_assignments")])
            self.assertEqual(2, connection.execute("SELECT COUNT(*) FROM repository_group_events").fetchone()[0])
        restored = Controller.from_root(target)
        self.assertFalse(restored.policy_body["profiles"]["orchestrator_core"]["restricted_parallelism"], "the database's version wins over the file that came with the backup")
        self.assertEqual("personal_private", restored.registry.get(REPOSITORY).policy_profile)
        self.assertEqual({"policies": 2, "retry": 1, "capacity": 1}, restored.current_policy_versions())
        self.assertEqual([REPOSITORY], Groups(restored.db).members("example-group"))


if __name__ == "__main__":
    unittest.main()
