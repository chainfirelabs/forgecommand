"""FC-41.4 NF3e2a: ``Controller.apply_live_settings`` applies the saved folder settings and endpoint tiers to the running controller, and nothing else.

Scratch root, no network, no live controller.  Public seams only: the controller's methods, its ``settings`` and the audit table.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import directory_grants as grants
from forgecommand import folder_import
from forgecommand import writable_folders
from forgecommand.capabilities import CapabilityRequirement, WorkerCapability, select_capability
from forgecommand.config import Settings
from forgecommand.controller import Controller
from forgecommand.errors import ConductorError
from tests import fast_fixtures
from tests.cloud_fixtures import allow_cloud
from tests.test_directory_grant_sandbox import GrantDispatchWorld

EVENT = "SETTINGS_APPLIED_LIVE"
BLOCKED = "DISPATCH_CONFIGURATION_RELOAD_BLOCKED"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class LiveSettings(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "controller"
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", self.root / "config")
        self.repo = Path(self.temp.name) / "repo"
        fast_fixtures.make_repository(self.repo)
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"]["example/forgecommand"]["local_checkout"] = str(self.repo)
        registry_path.write_text(json.dumps(registry))
        self.config = self.root / "config" / "controller.json"
        self.folder = Path(self.temp.name) / "shared" / "one"
        self.folder.mkdir(parents=True)
        self.controller = Controller.from_root(self.root)
        allow_cloud(self.controller.db)
        self.original_body = self.body()

    def body(self) -> dict:
        return json.loads(self.config.read_text())

    def save(self, **changes: object) -> None:
        self.config.write_text(json.dumps({**self.body(), **changes}, indent=2) + "\n")

    def events(self) -> list[dict]:
        return [json.loads(row["details_json"]) for row in self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type=?", (EVENT,))]

    def tier_rows(self, endpoint_id: str) -> list[str]:
        """The tier on every capability row that names the endpoint (local and remote), found by its evidence."""
        return [row["capability_tier"] for row in self.controller.list_capabilities() if json.loads(row["evidence_json"]).get("inference_endpoint_id") == endpoint_id]

    def refresh_rows(self) -> None:
        with patch("forgecommand.controller.endpoint_healthy", return_value=True):
            self.controller.refresh_capabilities()

    def tier_edit(self, tier: str) -> dict:
        endpoints = self.body()["inference_endpoints"]
        return {"inference_endpoints": {**endpoints, "endpoints": [{**item, "capability_tier": tier} if index == 0 else item for index, item in enumerate(endpoints["endpoints"])]}}

    def test_the_three_keys_apply_and_nothing_else_changes(self) -> None:
        before = self.controller.settings
        first = before.inference_endpoints[0]
        new_tier = "basic" if first.capability_tier != "basic" else "standard"
        self.save(directory_grant_roots=[str(self.folder)], writable_folders=[{"path": str(self.folder), "account": None}], **self.tier_edit(new_tier))
        self.assertEqual(["directory_grant_roots", "writable_folders", "capability_tier"], self.controller.apply_live_settings(actor="alex"))
        after = self.controller.settings
        self.assertEqual((str(self.folder.resolve()),), tuple(str(Path(item).resolve()) for item in after.directory_grant_roots))
        self.assertEqual(1, len(after.writable_folders))
        self.assertEqual(new_tier, after.inference_endpoints[0].capability_tier)
        # mutant: any other setting or endpoint field is taken from the file; putting the three back must give back exactly the old Settings
        restored = replace(after, directory_grant_roots=before.directory_grant_roots, writable_folders=before.writable_folders,
                           inference_endpoints=tuple(replace(item, capability_tier=old.capability_tier) for item, old in zip(after.inference_endpoints, before.inference_endpoints)))
        self.assertEqual(before, restored)
        # S7: one event says who and what triggered it, what each key was and became, and which file content it came from
        (event,) = self.events()
        self.assertEqual(["directory_grant_roots", "writable_folders", "capability_tier"], event["keys"])
        self.assertEqual(("admin", "alex"), (event["source"], event["actor"]))
        self.assertEqual(hashlib.sha256(self.config.read_bytes()).hexdigest(), event["controller_json_sha256"])
        self.assertEqual({"before": [], "after": [str(self.folder.resolve())]}, {key: [str(Path(item).resolve()) for item in value] for key, value in event["changes"]["directory_grant_roots"].items()})
        self.assertEqual({"before": [], "after": [{"path": str(self.folder.resolve()), "account": None}]}, {key: [{**item, "path": str(Path(item["path"]).resolve())} for item in value] for key, value in event["changes"]["writable_folders"].items()})
        self.assertEqual({"before": before.inference_endpoints[0].capability_tier, "after": new_tier}, event["changes"]["capability_tier"][first.endpoint_id])

    def test_a_tier_change_refreshes_the_capabilities(self) -> None:
        tier = self.controller.settings.inference_endpoints[0].capability_tier
        new_tier = "basic" if tier != "basic" else "standard"
        self.save(**self.tier_edit(new_tier))
        seen: list[bool] = []
        original = self.controller.refresh_capabilities
        self.controller.refresh_capabilities = lambda *args, **kwargs: (seen.append(True), original(*args, **kwargs))[1]
        self.assertEqual(["capability_tier"], self.controller.apply_live_settings())
        self.assertEqual([True], seen)
        self.save(writable_folders=[{"path": str(self.folder), "account": None}])          # a folder change refreshes nothing
        self.assertEqual(["writable_folders"], self.controller.apply_live_settings())
        self.assertEqual([True], seen)

    def test_nothing_changed_records_nothing(self) -> None:
        self.assertEqual([], self.controller.apply_live_settings())
        self.assertEqual([], self.events())
        self.save(writable_folders=[{"path": str(self.folder), "account": None}])
        self.controller.apply_live_settings()
        self.assertEqual([], self.controller.apply_live_settings())
        self.assertEqual(1, len(self.events()))

    def test_a_file_that_does_not_load_changes_nothing(self) -> None:
        before = self.controller.settings
        self.config.write_text('{"writable_folders": [')
        with self.assertRaises(ConductorError):
            self.controller.apply_live_settings()
        self.config.write_text(json.dumps(self.original_body))
        self.save(writable_folders=[{"path": str(self.folder.parent / "missing"), "account": None}])
        with self.assertRaises(ConductorError):
            self.controller.apply_live_settings()
        self.assertEqual(before, self.controller.settings)
        self.assertEqual([], self.events())

    def start_worker(self) -> dict:
        """A real ACTIVE lease (as tests.test_controller makes one); afterwards the controller's settings are the saved file's, so only what a test saves next differs."""
        self.controller.settings = replace(self.controller.settings, omp_execution_transport="herdr-tui", allow_unchecked_results=True)
        self.controller.add_task(task_id="D", repository_id="example/forgecommand", objective="edit", risk_class="LOW", documentation_policy="auto")
        self.controller.refresh_ready()
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.create_workspace = lambda **_: {"result": {"root_pane": {"pane_id": "w1:p1", "workspace_id": "w1"}}}
        self.controller.herdr.start_omp = lambda *args, **kwargs: {"result": {}}
        self.controller.herdr.prompt_agent = lambda *args, **kwargs: {"result": {}}
        with patch("forgecommand.controller.endpoint_healthy", return_value=True):
            receipt = self.controller.dispatch_task("D")
        self.assertEqual("ACTIVE", self.controller.db.query("SELECT state FROM leases")[0]["state"])
        self.controller.settings = Settings.from_root(self.root)
        return receipt

    def blocked(self) -> tuple[int, str | None]:
        flag = self.controller.db.query("SELECT value FROM controller_metadata WHERE key='dispatch_configuration_reload_blocked'")
        return len(self.controller.db.query("SELECT 1 FROM audit_events WHERE event_type=?", (BLOCKED,))), (flag[0]["value"] if flag else None)

    def test_a_command_line_save_of_the_live_keys_applies_at_the_next_cycle_while_a_worker_runs_and_blocks_nothing(self) -> None:
        """S4: the lease and its attempt are untouched, the folder applies, and since nothing else differs no 'configuration changed' outage is recorded."""
        receipt = self.start_worker()
        leases = "SELECT lease_id,state,lease_expires FROM leases ORDER BY lease_id"
        lease_rows = [tuple(row) for row in self.controller.db.query(leases)]
        transport = self.controller.settings.omp_execution_transport
        self.save(writable_folders=[{"path": str(self.folder), "account": None}])
        with patch("forgecommand.controller.endpoint_healthy", return_value=True):
            self.controller.dispatch_ready()
        self.assertEqual(1, len(self.controller.settings.writable_folders))
        self.assertEqual(transport, self.controller.settings.omp_execution_transport)
        self.assertEqual(lease_rows, [tuple(row) for row in self.controller.db.query(leases)])
        self.assertEqual(receipt["attempt_id"], self.controller.db.query("SELECT attempt_id FROM attempts ORDER BY attempt_id")[0]["attempt_id"])
        (event,) = self.events()
        self.assertEqual((["writable_folders"], "dispatch-cycle", "controller"), (event["keys"], event["source"], event["actor"]))
        self.assertEqual((0, None), self.blocked())

    def test_a_residual_non_live_change_still_blocks_and_clears_once_only_live_keys_differ(self) -> None:
        self.start_worker()
        self.save(writable_folders=[{"path": str(self.folder), "account": None}], omp_executable=str(self.root / "other-omp"))
        with patch("forgecommand.controller.endpoint_healthy", return_value=True):
            self.controller.dispatch_ready()
        self.assertEqual(1, len(self.controller.settings.writable_folders))             # the live key still applied
        self.assertEqual((1, "true"), self.blocked())                                    # the executable did not: it waits for no worker to run
        self.save(omp_executable=self.original_body["omp_executable"])
        with patch("forgecommand.controller.endpoint_healthy", return_value=True):
            self.controller.dispatch_ready()
        self.assertEqual((1, "false"), self.blocked())                                   # only live keys differed this time: the blocked flag is cleared as at an idle cycle

    def test_a_blocked_save_during_work_is_a_plain_blocked_event_naming_fields_not_values_and_the_running_step(self) -> None:
        from forgecommand import attention
        self.start_worker()
        secret_path = str(self.root / "other-omp-SECRETVALUE")
        self.save(omp_executable=secret_path)
        with patch("forgecommand.controller.endpoint_healthy", return_value=True):
            self.controller.dispatch_ready()
        self.assertEqual((1, "true"), self.blocked())
        audit = self.controller.db.query("SELECT reason,details_json FROM audit_events WHERE event_type=?", (BLOCKED,))[0]
        self.assertEqual("saved settings apply when the running steps finish", audit["reason"])
        details = json.loads(audit["details_json"])
        self.assertIn("omp_executable", details["fields"])
        self.assertEqual(1, details["running"])
        self.assertNotIn("SECRETVALUE", audit["details_json"])
        presentation = json.loads(self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type='OPERATOR_PRESENTATION_EVENT'")[0]["details_json"])
        self.assertEqual(("BLOCKED", "BLOCKED"), (presentation["category"], presentation["condition"]))
        with self.controller.db.connect() as connection:
            (item,) = attention._configuration_item(connection)
        self.assertEqual("Saved settings wait for 1 running step to finish", item.title)
        text = " ".join(value for _, value in item.facts)
        self.assertIn("forgecommand task cancel D", text)
        self.assertIn("starts again by itself", text)
        self.assertNotIn("SECRETVALUE", text + " ".join(v for _, v in item.evidence))
        self.assertEqual("forgecommand status", item.command)
        self.assertEqual(["task.cancel"], [c.intent for c in item.choices])
        self.assertEqual("D", item.choices[0].target)

    def test_a_structural_save_says_the_service_must_be_restarted(self) -> None:
        from forgecommand import attention
        blocked = replace(self.controller.settings, root=self.controller.settings.root / "different-controller-root")
        with patch("forgecommand.controller.Settings.from_root", return_value=blocked):
            self.assertFalse(self.controller._refresh_dispatch_configuration())
        with self.controller.db.connect() as connection:
            (item,) = attention._configuration_item(connection)
        text = " ".join(value for _, value in item.facts)
        self.assertIn("restart", text.lower())
        self.assertEqual((), item.choices)
        self.assertNotIn("different-controller-root", text)

    def test_a_cycle_that_read_the_file_before_a_live_save_cannot_bring_back_what_the_save_removed(self) -> None:
        self.save(writable_folders=[{"path": str(self.folder), "account": None}])
        self.controller.apply_live_settings()
        self.assertEqual(1, len(self.controller.settings.writable_folders))
        self.save(omp_executable=str(self.root / "other-omp"))             # a change only a full reload takes, so the cycle will swap
        real, calls = Settings.from_root, []

        def stale_then_save(root: object) -> Settings:
            seen = real(root)
            if not calls:
                calls.append(seen)
                self.save(writable_folders=[])                           # the administrator removes the folder after the cycle read the file
                self.controller.apply_live_settings(actor="alex")
                self.assertEqual((), self.controller.settings.writable_folders)
            return seen

        with patch.object(Settings, "from_root", side_effect=stale_then_save), patch("forgecommand.controller.endpoint_healthy", return_value=True):
            self.controller.dispatch_ready()
        self.assertEqual(1, len(calls[0].writable_folders))                 # the first reading did have the folder
        self.assertEqual((), self.controller.settings.writable_folders)
        self.assertEqual(str(self.root / "other-omp"), self.controller.settings.omp_executable)        # and the cycle still applied the rest

    def test_a_lowered_tier_reaches_the_capability_rows_even_when_the_refresh_fails(self) -> None:
        """S1: the tier on the rows is written with the audit, before anything is published, so no attempt can start on the old tier."""
        endpoint = self.controller.settings.inference_endpoints[0].endpoint_id
        self.save(**self.tier_edit("advanced"))
        self.controller.apply_live_settings()
        self.refresh_rows()
        self.assertEqual({"advanced"}, set(self.tier_rows(endpoint)))
        self.save(**self.tier_edit("basic"))
        with patch.object(self.controller, "refresh_capabilities", side_effect=RuntimeError("endpoint probe failed")):
            self.assertEqual(["capability_tier"], self.controller.apply_live_settings(actor="alex"))
        self.assertEqual({"basic"}, set(self.tier_rows(endpoint)))
        self.assertEqual("basic", self.controller.settings.endpoint(endpoint).capability_tier)
        rows = [WorkerCapability.from_row(row) for row in self.controller.list_capabilities() if json.loads(row["evidence_json"]).get("inference_endpoint_id") == endpoint]
        needs = CapabilityRequirement(repository_id="example/forgecommand", model_role=rows[0].model_roles[0], required_tools=("read",), minimum_context=1, risk_class="LOW", minimum_tier="advanced")
        chosen = select_capability(rows, needs, now="2000-01-01T00:00:00+00:00")
        self.assertIsNone(chosen.selected)
        self.assertTrue(all("tier_below_required" in why for why in chosen.exclusions.values()), chosen.exclusions)

    def test_a_failed_audit_transaction_publishes_nothing_and_a_retry_still_records_it(self) -> None:
        """S3: the settings are published only after the record and the capability rows are committed."""
        endpoint = self.controller.settings.inference_endpoints[0].endpoint_id
        self.refresh_rows()
        tiers_before = self.tier_rows(endpoint)
        before = self.controller.settings
        self.save(writable_folders=[{"path": str(self.folder), "account": None}], **self.tier_edit("basic" if tiers_before[0] != "basic" else "advanced"))
        with patch.object(self.controller.db, "audit", side_effect=sqlite3.OperationalError("database is locked")), self.assertRaises(ConductorError) as caught:
            self.controller.apply_live_settings()
        self.assertIn("nothing was applied", str(caught.exception))
        self.assertEqual(before, self.controller.settings)
        self.assertEqual(tiers_before, self.tier_rows(endpoint))          # the tier rows rolled back with the record
        self.assertEqual([], self.events())
        self.assertEqual(["writable_folders", "capability_tier"], self.controller.apply_live_settings())      # the next try sees the difference and records it
        self.assertEqual(1, len(self.events()))

    def test_a_file_changing_while_it_is_read_applies_nothing(self) -> None:
        self.save(writable_folders=[{"path": str(self.folder), "account": None}])
        real = Settings.from_root

        def moving(root: object) -> Settings:
            seen = real(root)
            self.save(worker_limit=1, inference_slots=1, omp_executable=str(self.root / "moved-omp"))
            return seen

        before = self.controller.settings
        with patch.object(Settings, "from_root", side_effect=moving), self.assertRaises(ConductorError):
            self.controller.apply_live_settings()
        self.assertEqual(before, self.controller.settings)
        self.assertEqual([], self.events())

    def test_a_save_made_while_a_command_line_change_is_pending_records_both_keys_with_the_trigger(self) -> None:
        """S7: the admin's save applies the earlier command-line change too; the one event lists both keys, before and after, and names who triggered it."""
        self.save(directory_grant_roots=[str(self.folder)])            # a command-line save nobody has applied yet
        self.save(writable_folders=[{"path": str(self.folder), "account": None}])    # then the administrator's own save
        self.assertEqual(["directory_grant_roots", "writable_folders"], self.controller.apply_live_settings(actor="admin-device", source="admin"))
        (event,) = self.events()
        self.assertEqual({"directory_grant_roots", "writable_folders"}, set(event["changes"]))
        self.assertEqual(("admin", "admin-device"), (event["source"], event["actor"]))
        self.assertEqual(64, len(event["controller_json_sha256"]))

    def test_a_writable_folder_removed_live_is_refused_at_the_next_check_and_confirm_and_nothing_is_written(self) -> None:
        """S8: the folder is judged against the running controller's list every time, so a removal takes effect before the next import step."""
        viewer = SimpleNamespace(is_local=True, account=None)
        self.save(writable_folders=[{"path": str(self.folder), "account": None}])
        self.controller.apply_live_settings()
        self.assertTrue(folder_import.judge(self.controller, str(self.folder), self.controller.settings.writable_folders, viewer))
        writable_folders.check(str(self.folder), self.controller.settings.writable_folders, viewer)
        registry, files = set(self.controller.registry.repositories), sorted(self.folder.rglob("*"))
        self.save(writable_folders=[])
        self.controller.apply_live_settings(actor="alex")
        for refused in (lambda: folder_import.judge(self.controller, str(self.folder), self.controller.settings.writable_folders, viewer),
                        lambda: writable_folders.check(str(self.folder), self.controller.settings.writable_folders, viewer),
                        lambda: folder_import.confirm_import(self.controller, {"path": str(self.folder)}, self.controller.settings.writable_folders, viewer, actor="alex")):
            with self.assertRaises(ConductorError) as caught:
                refused()
            self.assertNotIn("Traceback", str(caught.exception))
            self.assertIn("folder", str(caught.exception).lower())
        self.assertEqual(registry, set(self.controller.registry.repositories))
        self.assertEqual(files, sorted(self.folder.rglob("*")))
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM folder_writes"))


class LiveGrantRoots(GrantDispatchWorld):
    def test_a_granted_directory_whose_root_is_removed_live_is_refused_for_the_next_step(self) -> None:
        """S2: the ledger still holds the grant, but the live roots no longer contain it, so the recheck made before a step is claimed refuses it."""
        config = self.root / "config" / "controller.json"
        body = json.loads(config.read_text())
        config.write_text(json.dumps({**body, "directory_grant_roots": [str(self.share)]}))
        self.controller.apply_live_settings()
        self.allow()
        packet = self.controller.create_attempt(self.task_id)
        live = grants.DirectoryGrants(self.controller.db, lambda: self.controller.settings.directory_grant_roots, None)
        self.assertEqual(1, len(live.recheck(self.task_id, packet)))
        config.write_text(json.dumps({**body, "directory_grant_roots": []}))
        self.assertEqual(["directory_grant_roots"], self.controller.apply_live_settings())
        with self.assertRaises(grants.DirectoryGrantUnavailable) as caught:
            live.recheck(self.task_id, packet)
        self.assertIn("no longer inside a folder", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
