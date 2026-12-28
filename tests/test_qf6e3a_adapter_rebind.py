"""QF-6e3a: ``adapter rebind`` renews an adapter's Fleet binding after a new activation, with no hand-written profile."""
from __future__ import annotations

import sqlite3

from forgecommand.adapter_lifecycle import AdapterLifecycle
from forgecommand.cli import build_parser
from forgecommand.environment_contracts import payload_sha256
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures
from tests.adapter_world import AdapterWorld

OLD = "orbit-planner-v1"
NEW = "orbit-planner-v1-r2"
WHO = {"actor": "operator-one", "reason": "fixture"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class RebindWorld(AdapterWorld):
    def stale_enabled(self) -> None:
        self.prove("orbit"); self.enable("orbit")
        self.assertIsNotNone(self.lifecycle.select("planner"))
        self.deactivate_and_activate_fleet("activation-two")
        self.assertIsNone(self.lifecycle.select("planner"), "the enabled adapter is bound to the previous epoch")

    def state(self, adapter_id: str) -> str:
        return self.lifecycle.status(adapter_id)["adapters"][0]["state"]


class RebindFlowTests(RebindWorld):
    def test_plan_then_confirm_makes_the_new_id_selectable_and_disables_the_old(self) -> None:
        self.stale_enabled()
        plan = self.lifecycle.rebind_plan(OLD)
        body = plan["payload"]
        self.assertEqual(payload_sha256(body), plan["payload_sha256"])
        self.assertEqual((OLD, NEW), (body["adapter_id"], body["new_adapter_id"]))
        self.assertEqual("ENABLED", body["adapter_state"])
        change = body["binding_change"]
        self.assertEqual("activation-one", change["old"]["activation_event_id"])
        self.assertEqual("activation-two", change["new"]["activation_event_id"])
        self.assertGreater(change["new"]["activation_epoch"], change["old"]["activation_epoch"])
        self.assertEqual("registry", body["conformance"]["mode"])
        self.assertEqual(["register", "conformance", "enable", "disable_old"], [item["step"] for item in body["steps"]])
        # Planning writes nothing.
        self.assertEqual(1, self.db.query("SELECT COUNT(*) AS n FROM assistant_adapter_profiles")[0]["n"])
        result = self.lifecycle.rebind(OLD, confirm=plan["payload_sha256"], **WHO)
        self.assertEqual(NEW, result["new_adapter_id"])
        selected = self.lifecycle.select("planner")
        self.assertEqual(NEW, selected.adapter_id)
        self.assertEqual("DISABLED", self.state(OLD)); self.assertEqual("ENABLED", self.state(NEW))
        # Only the binding differs from the old profile.
        old = self.lifecycle._stored_profile  # noqa: SLF001
        with self.db.transaction(immediate=False) as connection:
            a = old(connection, OLD, "assistant").to_object()["payload"]; b = old(connection, NEW, "assistant").to_object()["payload"]
        for key in a:
            if key not in {"adapter_id", "qualification_binding"}:
                self.assertEqual(a[key], b[key], key)
        self.assertEqual(NEW, b["adapter_id"])
        # A second run has nothing to do.
        with self.assertRaisesRegex(ConfigurationError, "nothing to do"):
            self.lifecycle.rebind_plan(OLD)

    def test_rebind_of_a_rebound_id_increments_the_suffix(self) -> None:
        self.stale_enabled()
        self.lifecycle.rebind(OLD, confirm=self.lifecycle.rebind_plan(OLD)["payload_sha256"], **WHO)
        self.deactivate_and_activate_fleet("activation-three")
        self.assertIsNone(self.lifecycle.select("planner"))
        plan = self.lifecycle.rebind_plan(NEW)
        self.assertEqual(OLD + "-r3", plan["payload"]["new_adapter_id"])
        self.lifecycle.rebind(NEW, confirm=plan["payload_sha256"], **WHO)
        self.assertEqual(OLD + "-r3", self.lifecycle.select("planner").adapter_id)

    def test_a_never_enabled_stale_adapter_is_rebound_but_not_enabled(self) -> None:
        self.prove("orbit")
        self.deactivate_and_activate_fleet("activation-two")
        plan = self.lifecycle.rebind_plan(OLD)
        self.assertEqual("not needed", plan["payload"]["steps"][2]["status"], "the rebind keeps the old adapter's state")
        self.assertEqual("done", plan["payload"]["steps"][3]["status"], "there is no enabled old adapter to disable")
        result = self.lifecycle.rebind(OLD, confirm=plan["payload_sha256"], **WHO)
        self.assertNotIn("enabled " + NEW, result["completed"])
        self.assertIsNone(self.lifecycle.select("planner"), "a rebind never enables an adapter the person had not enabled")
        self.assertEqual(NEW, self.lifecycle.enable(NEW, confirm=self.lifecycle.enable_plan(NEW)["payload_sha256"], **WHO)["adapter_id"])
        self.assertEqual(NEW, self.lifecycle.select("planner").adapter_id)
        with self.assertRaisesRegex(ConfigurationError, "nothing to do"):
            self.lifecycle.rebind_plan(OLD)

    def test_the_intent_callback_carries_enable_and_disable(self) -> None:
        self.stale_enabled()
        seen: list[tuple[str, str]] = []

        def submit(intent: str, target: str, params: dict) -> object:
            seen.append((intent, target))
            if intent == "adapter.enable":
                return self.lifecycle.enable(target, confirm=params["confirm"], actor=params["actor"], reason=params["reason"])
            return self.lifecycle.disable(target, actor=params["actor"], reason=params["reason"])

        self.lifecycle.rebind(OLD, confirm=self.lifecycle.rebind_plan(OLD)["payload_sha256"], submit=submit, **WHO)
        self.assertEqual([("adapter.enable", NEW), ("adapter.disable", OLD)], seen)


class RebindRefusalTests(RebindWorld):
    def test_current_binding_is_nothing_to_do(self) -> None:
        self.prove("orbit"); self.enable("orbit")
        with self.assertRaisesRegex(ConfigurationError, "nothing to do"):
            self.lifecycle.rebind_plan(OLD)

    def test_unregistered_and_removed_adapters_are_refused(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "not registered"):
            self.lifecycle.rebind_plan("no-such-adapter")
        self.prove("orbit")
        self.lifecycle.remove(OLD, **WHO)
        self.deactivate_and_activate_fleet("activation-two")
        with self.assertRaisesRegex(ConfigurationError, "removed"):
            self.lifecycle.rebind_plan(OLD)

    def test_no_active_head_is_refused(self) -> None:
        connection = sqlite3.connect(":memory:")
        connection.row_factory = sqlite3.Row
        connection.execute("CREATE TABLE fleet_activation_events(sequence_id INTEGER PRIMARY KEY, event_type TEXT)")
        with self.assertRaisesRegex(ConfigurationError, "No Fleet is active"):
            self.lifecycle._active_head(connection)  # noqa: SLF001
        connection.execute("INSERT INTO fleet_activation_events(event_type) VALUES('DEACTIVATED')")
        with self.assertRaisesRegex(ConfigurationError, "No Fleet is active"):
            self.lifecycle._active_head(connection)  # noqa: SLF001

    def test_capability_missing_from_the_head_snapshot_is_refused(self) -> None:
        self.prove("orbit")
        self.deactivate_and_activate_fleet("activation-two")
        original = AdapterLifecycle._active_head

        def trimmed(self_, connection):
            head, body = original(self_, connection)
            return head, {**body, "qualification_snapshot": []}
        AdapterLifecycle._active_head = trimmed  # type: ignore[method-assign]
        self.addCleanup(setattr, AdapterLifecycle, "_active_head", original)
        with self.assertRaisesRegex(ConfigurationError, "does not include a qualification for capability"):
            self.lifecycle.rebind_plan(OLD)

    def test_new_id_already_registered_with_a_different_profile_is_refused(self) -> None:
        self.prove("orbit")
        # An r2 profile bound to the first activation (different binding) occupies the name.
        occupying = self.profile_object("orbit", adapter_id=NEW)
        self.lifecycle.register(occupying, profile_type="assistant", **WHO)
        self.deactivate_and_activate_fleet("activation-two")
        with self.assertRaisesRegex(ConfigurationError, "already registered with a different profile"):
            self.lifecycle.rebind_plan(OLD)
        self.assertEqual(OLD + "-r3", self.lifecycle.rebind_plan(NEW)["payload"]["new_adapter_id"])

    def test_over_long_ids_are_refused_plainly(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "128-character limit"):
            AdapterLifecycle._rebound_id("a" * 127)


class RebindSafetyTests(RebindWorld):
    def test_digest_mismatch_and_state_change_are_refused_without_writes(self) -> None:
        self.stale_enabled()
        with self.assertRaisesRegex(ConfigurationError, "does not match"):
            self.lifecycle.rebind(OLD, confirm="0" * 64, **WHO)
        stale_plan = self.lifecycle.rebind_plan(OLD)["payload_sha256"]
        self.deactivate_and_activate_fleet("activation-three")
        with self.assertRaisesRegex(ConfigurationError, "does not match"):
            self.lifecycle.rebind(OLD, confirm=stale_plan, **WHO)
        self.assertEqual(1, self.db.query("SELECT COUNT(*) AS n FROM assistant_adapter_profiles")[0]["n"])
        self.assertEqual("ENABLED", self.state(OLD))

    def test_partial_run_names_what_finished_and_a_rerun_resumes(self) -> None:
        self.stale_enabled()
        plan = self.lifecycle.rebind_plan(OLD)

        def failing(intent: str, target: str, params: dict) -> object:
            raise ConfigurationError("simulated enable refusal")

        with self.assertRaises(ConfigurationError) as caught:
            self.lifecycle.rebind(OLD, confirm=plan["payload_sha256"], submit=failing, **WHO)
        message = str(caught.exception)
        self.assertIn("stopped at the enable step", message); self.assertIn("registered " + NEW, message)
        self.assertIn("proved " + NEW + " conformant", message); self.assertIn(f"adapter rebind {OLD} --plan", message)
        self.assertEqual("ENABLED", self.state(OLD)); self.assertIsNone(self.lifecycle.select("planner"))
        # The old digest no longer matches because steps are now done; a fresh plan skips them.
        with self.assertRaisesRegex(ConfigurationError, "does not match"):
            self.lifecycle.rebind(OLD, confirm=plan["payload_sha256"], **WHO)
        resumed = self.lifecycle.rebind_plan(OLD)
        self.assertEqual(["done", "done", "pending", "pending"], [item["status"] for item in resumed["payload"]["steps"]])
        self.lifecycle.rebind(OLD, confirm=resumed["payload_sha256"], **WHO)
        self.assertEqual(NEW, self.lifecycle.select("planner").adapter_id)
        self.assertEqual(1, self.db.query("SELECT COUNT(*) AS n FROM adapter_conformance_intents WHERE assistant_adapter_id=?", (NEW,))[0]["n"])

    def test_a_nonconformant_result_stops_the_rebind_before_enabling(self) -> None:
        self.stale_enabled()
        plan = self.lifecycle.rebind_plan(OLD)
        original = AdapterLifecycle.conformance_run

        def nonconformant(self_, plan_, **kwargs):
            return {"status": "NONCONFORMANT"}
        AdapterLifecycle.conformance_run = nonconformant  # type: ignore[method-assign]
        self.addCleanup(setattr, AdapterLifecycle, "conformance_run", original)
        with self.assertRaisesRegex(ConfigurationError, "finished as NONCONFORMANT"):
            self.lifecycle.rebind(OLD, confirm=plan["payload_sha256"], **WHO)
        self.assertIsNone(self.lifecycle.select("planner")); self.assertEqual("ENABLED", self.state(OLD))


class RebindCliTests(RebindWorld):
    def test_parser_accepts_rebind(self) -> None:
        args = build_parser().parse_args(["adapter", "rebind", OLD, "--confirm", "a" * 64, "--actor", "me", "--reason", "why"])
        self.assertEqual(("rebind", OLD, "a" * 64), (args.adapter_lifecycle_command, args.adapter_id, args.confirm))
        self.assertTrue(build_parser().parse_args(["adapter", "rebind", OLD, "--plan"]).plan)

    def test_cli_plan_and_confirm_on_a_temp_database(self) -> None:
        self.stale_enabled()
        code, plan = self.run_cli("adapter", "rebind", OLD, "--plan")
        self.assertEqual((4, NEW), (code, plan["payload"]["new_adapter_id"]))
        code, usage = self.run_cli("adapter", "rebind", OLD)
        self.assertEqual((1, "ADAPTER_USAGE"), (code, usage["error"]["code"]))
        code, usage = self.run_cli("adapter", "rebind", OLD, "--confirm", plan["payload_sha256"])
        self.assertEqual((1, "ADAPTER_USAGE"), (code, usage["error"]["code"]))
        code, refused = self.run_cli("adapter", "rebind", OLD, "--confirm", "f" * 64, "--actor", "operator-one", "--reason", "fixture")
        self.assertEqual(1, code); self.assertIn("does not match", refused["error"]["message"])
        code, done = self.run_cli("adapter", "rebind", OLD, "--confirm", plan["payload_sha256"], "--actor", "operator-one", "--reason", "fixture")
        self.assertEqual((0, NEW), (code, done["new_adapter_id"]))
        statuses = {item["adapter_id"]: item["state"] for item in self.run_cli("adapter", "status")[1]["adapters"]}
        self.assertEqual({OLD: "DISABLED", NEW: "ENABLED"}, statuses)
        self.assertEqual(NEW, self.load_lifecycle().select("planner").adapter_id)
