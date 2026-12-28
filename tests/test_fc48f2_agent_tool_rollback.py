"""FC-48f2 (contract D7): `agent-tool rollback` plans the previous activation's qualification snapshot; records that are no longer dispatch-grade mean requalification, and nothing is activated."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import shutil
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from forgecommand import __version__, build_identity, cli
from forgecommand.environment_contracts import FleetManifest
from forgecommand.errors import ConfigurationError
from forgecommand.fleet_lifecycle import FleetLifecycle
from forgecommand.intents import ledger_actor, local_principal

from tests.agent_tool_seam import accepts_any_record
from tests.test_fc48c_dispatch_agent_tool import PROGRAM_V1, PROGRAM_V2, VERSION_1, VERSION_2, AcpDispatchWorld, tool_of
from tests.test_fc48c_dispatch_agent_tool import setUpModule as _setup_module  # noqa: F401
from tests.test_qualified_dispatch import OTHER_BUILD


class RollbackWorld(AcpDispatchWorld):
    def store_tool(self, payload: bytes, version: str):
        source = self.source_dir / f"source-{version.replace('/', '-')}"
        source.write_bytes(payload)
        source.chmod(0o755)
        return self.store.store(source, adapter_id=tool_of(version, payload)["adapter_id"], version=version)

    def events(self) -> int:
        return self.controller.db.query("SELECT COUNT(*) c FROM fleet_activation_events")[0]["c"]

    def two_activations(self, *first: dict, lenient_first: bool = False) -> None:
        """Activate the Fleet with ``first`` records (qualification-1), then again with a second dispatch-grade record (qualification-2 on the second agent tool)."""
        ledger = self.controller.contract_ledger
        self.manifest = ledger.append_fleet(FleetManifest.from_object(self.fleet_payload()), actor="operator-one", reason="fixture")
        for index, options in enumerate([*first, {"agent_tool": tool_of(VERSION_2, PROGRAM_V2), "qid": "qualification-2"}]):
            record = self.record(self.manifest.digest, **{"qid": f"qualification-{index + 1}", **options})
            ledger.append_qualification(record, actor="operator-one", reason="fixture")
        controller = self.controller
        real = controller.fleet_lifecycle
        lenient = FleetLifecycle(controller.db, controller.contract_ledger, audit=controller.db.audit, controller_version=__version__, policy_version=controller.policy.version, dispatch_grade=accepts_any_record)
        for event_id, qid, life in (("activation-one", "qualification-1", lenient if lenient_first else real), ("activation-two", "qualification-2", real)):
            record = controller.contract_ledger.get_qualification(qid)
            refs = [{"qualification_id": qid, "payload_sha256": record.digest}]
            plan = life.plan_activation(fleet_id="fleet-one", qualification_snapshot=refs)
            ids = [f"confirm-{event_id}-{n}" for n in range(len(life.required_confirmation_types(plan)))]
            plan = life.plan_activation(fleet_id="fleet-one", qualification_snapshot=refs, confirmation_ids=ids)
            self.confirm(life, plan, ids)
            life.activate(event_id=event_id, plan=plan, confirmation=plan["plan_digest"], actor="operator-one", reason="activate")
        self.first_refs = [{"qualification_id": "qualification-1", "payload_sha256": controller.contract_ledger.get_qualification("qualification-1").digest}]

    def confirm(self, life: FleetLifecycle, plan: dict, ids: list[str], actor: str = "operator-one") -> None:
        posture = hashlib.sha256(json.dumps(plan["network_posture"], sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        for confirmation_id, kind in zip(ids, life.required_confirmation_types(plan)):
            life.record_confirmation(confirmation_id=confirmation_id, confirmation_type=kind, fleet_id="fleet-one", plan_digest=plan["plan_digest"], deployment_profile_id=plan["deployment_profile_id"],
                                     network_posture_digest=posture, expires_at=(self.now + timedelta(days=1)).isoformat(timespec="seconds"), actor=actor, reason="confirm")

    def confirmed_rollback_plan(self, tag: str = "roll", actor: str = "operator-one") -> dict:
        """A rollback plan that names one confirmation id per required type, with each confirmed."""
        life = self.controller.fleet_lifecycle
        ids = [f"confirm-{tag}-{n}" for n in range(len(life.required_confirmation_types(self.controller.plan_agent_tool_rollback())))]
        plan = self.controller.plan_agent_tool_rollback(confirmation_ids=ids)
        self.confirm(life, plan, ids, actor)
        return plan

    def refuses(self, *words: str) -> str:
        before = self.events()
        with self.assertRaises(ConfigurationError) as caught:
            self.controller.plan_agent_tool_rollback()
        message = str(caught.exception)
        for word in ("qualification-1", "Requalification is needed", "Nothing was activated", *words):
            self.assertIn(word, message)
        self.assertEqual(before, self.events(), "the chain gained no event")
        return message


class RollbackPlanTests(RollbackWorld):
    def test_a_previous_snapshot_that_is_still_dispatch_grade_is_planned_and_activated(self) -> None:
        self.store_tool(PROGRAM_V1, VERSION_1)
        self.store_tool(PROGRAM_V2, VERSION_2)
        self.two_activations({"agent_tool": tool_of(VERSION_1, PROGRAM_V1)})
        plan = self.confirmed_rollback_plan()
        self.assertEqual(self.first_refs, plan["qualification_snapshot"])
        before = self.events()
        self.controller.activate_fleet(event_id="activation-three", plan=plan, confirmation=plan["plan_digest"], actor="operator-one", reason="roll back")
        self.assertEqual(before + 1, self.events())
        head = json.loads(self.controller.db.query("SELECT payload_json FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1")[0]["payload_json"])
        self.assertEqual(("ACTIVATED", "activation-three", self.first_refs), (head["event_type"], head["event_id"], head["qualification_snapshot"]))

    def test_a_stale_controller_build_needs_requalification(self) -> None:
        self.store_tool(PROGRAM_V1, VERSION_1)
        self.store_tool(PROGRAM_V2, VERSION_2)
        self.two_activations({"agent_tool": tool_of(VERSION_1, PROGRAM_V1)})
        build_identity.controller_build.cache_clear()
        try:
            with patch("forgecommand.build_identity.compute_build_digest", return_value=OTHER_BUILD):
                build_identity.controller_build.cache_clear()
                self.refuses("QUALIFICATION_CONTROLLER_BUILD_MISMATCH", "requalify-fleet")
        finally:
            build_identity.controller_build.cache_clear()

    def test_a_previous_record_without_an_agent_tool_needs_requalification(self) -> None:
        self.store_tool(PROGRAM_V2, VERSION_2)
        self.two_activations({}, lenient_first=True)
        self.refuses("AGENT_TOOL_UNRECORDED")

    def test_a_missing_stored_copy_needs_requalification(self) -> None:
        stored = self.store_tool(PROGRAM_V1, VERSION_1)
        self.store_tool(PROGRAM_V2, VERSION_2)
        self.two_activations({"agent_tool": tool_of(VERSION_1, PROGRAM_V1)})
        stored.directory.chmod(0o700)
        shutil.rmtree(stored.directory)
        self.refuses("AGENT_TOOL_COPY_MISSING")

    def test_a_changed_stored_copy_needs_requalification(self) -> None:
        stored = self.store_tool(PROGRAM_V1, VERSION_1)
        self.store_tool(PROGRAM_V2, VERSION_2)
        self.two_activations({"agent_tool": tool_of(VERSION_1, PROGRAM_V1)})
        stored.program.chmod(0o700)
        stored.program.write_bytes(PROGRAM_V1 + b"# tampered\n")
        self.refuses("AGENT_TOOL_COPY_CHANGED")

    def test_a_later_fail_for_the_previous_tool_needs_requalification(self) -> None:
        self.store_tool(PROGRAM_V1, VERSION_1)
        self.store_tool(PROGRAM_V2, VERSION_2)
        self.two_activations({"agent_tool": tool_of(VERSION_1, PROGRAM_V1)})
        self.controller.contract_ledger.append_qualification(
            self.record(self.manifest.digest, qid="qualification-3", agent_tool=tool_of(VERSION_1, PROGRAM_V1), result="FAIL", observed=self.now - timedelta(minutes=10)), actor="operator-one", reason="fixture")
        self.refuses("NO_FRESH_EXACT_QUALIFICATION")

    def test_one_activation_only_has_nothing_to_roll_back_to(self) -> None:
        self.qualify()
        before = self.events()
        with self.assertRaises(ConfigurationError) as caught:
            self.controller.plan_agent_tool_rollback()
        self.assertIn("no earlier activation", str(caught.exception))
        self.assertEqual(before, self.events())

    def test_an_inactive_fleet_has_nothing_to_roll_back(self) -> None:
        with self.assertRaises(ConfigurationError) as caught:
            self.controller.plan_agent_tool_rollback()
        self.assertIn("No Fleet is active", str(caught.exception))


class RollbackCliTests(RollbackWorld):
    def run_cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        # (the command opens its own controller from disk; point it at this world's agent program, as `agent-tool status` does)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(self.root), "agent-tool", "rollback", *argv])
        return code, out.getvalue(), err.getvalue()

    def prepared(self) -> None:
        self.store_tool(PROGRAM_V1, VERSION_1)
        self.store_tool(PROGRAM_V2, VERSION_2)
        self.two_activations({"agent_tool": tool_of(VERSION_1, PROGRAM_V1)})

    def test_plan_prints_the_previous_snapshot_and_changes_nothing(self) -> None:
        self.prepared()
        before = self.events()
        code, out, err = self.run_cli("--plan")
        self.assertEqual(4, code, err)
        self.assertEqual(self.first_refs, json.loads(out)["qualification_snapshot"])
        self.assertIn("confirmation(s)", err)
        self.assertEqual(before, self.events())

    def test_plan_refuses_in_plain_words_when_the_record_is_no_longer_dispatch_grade(self) -> None:
        self.prepared()
        stored = self.store_tool(PROGRAM_V1, VERSION_1)
        stored.program.chmod(0o700)
        stored.program.write_bytes(PROGRAM_V1 + b"# tampered\n")
        before = self.events()
        code, out, err = self.run_cli("--plan")
        self.assertNotEqual(0, code)
        self.assertIn("Requalification is needed", out + err)
        self.assertEqual(before, self.events())

    def test_confirm_activates_the_planned_rollback(self) -> None:
        self.prepared()
        # P11-06: `agent-tool` records the local principal, not the typed --actor label, so the confirmations are made as that principal
        principal = ledger_actor(local_principal(Path(self.controller.settings.database).parent).principal_id)
        plan = self.confirmed_rollback_plan("cli", principal)
        plan_file = self.root / "rollback-plan.json"
        plan_file.write_text(json.dumps(plan))
        before = self.events()
        code, out, err = self.run_cli("--confirm", plan["plan_digest"], "--plan-file", str(plan_file), "--event-id", "activation-three", "--actor", "operator-one", "--reason", "roll back")
        self.assertEqual(0, code, err)
        self.assertEqual("activation-three", json.loads(out)["event_id"])
        self.assertEqual(before + 1, self.events())

    def test_confirm_with_a_wrong_digest_is_refused_and_changes_nothing(self) -> None:
        self.prepared()
        plan = self.confirmed_rollback_plan("cli")
        plan_file = self.root / "rollback-plan.json"
        plan_file.write_text(json.dumps(plan))
        before = self.events()
        code, out, err = self.run_cli("--confirm", "0" * 64, "--plan-file", str(plan_file), "--event-id", "activation-three", "--actor", "operator-one", "--reason", "roll back")
        self.assertNotEqual(0, code)
        self.assertIn("Nothing was changed", out + err)
        self.assertEqual(before, self.events())

    def test_two_confirms_of_one_plan_at_once_activate_once_and_the_second_is_told_why(self) -> None:
        # FC-48s6: the command takes no controller lock (it runs beside `serve`); another confirm landing between this one's plan check and its write is refused there.
        from forgecommand.controller import Controller
        self.prepared()
        plan = self.confirmed_rollback_plan("cli")
        plan_file = self.root / "rollback-plan.json"
        plan_file.write_text(json.dumps(plan))
        before = self.events()
        real = Controller.activate_fleet

        def other_terminal_first(controller, **kwargs):
            real(self.controller, event_id="activation-other", plan=plan, confirmation=plan["plan_digest"], actor="operator-one", reason="roll back too")
            return real(controller, **kwargs)

        with patch.object(Controller, "activate_fleet", other_terminal_first):
            code, out, err = self.run_cli("--confirm", plan["plan_digest"], "--plan-file", str(plan_file), "--event-id", "activation-three", "--actor", "operator-one", "--reason", "roll back")
        self.assertNotEqual(0, code)
        self.assertIn("ROLLBACK_REFUSED", out + err)
        self.assertIn("The rollback was not activated", out + err)
        self.assertIn("agent-tool rollback --plan", out + err)
        self.assertEqual(before + 1, self.events(), out + err)
        self.assertEqual("activation-other", self.controller.db.query("SELECT event_id FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1")[0]["event_id"], "only the other terminal's rollback was recorded")

    def test_confirm_without_its_inputs_is_refused_and_changes_nothing(self) -> None:
        self.prepared()
        before = self.events()
        code, out, err = self.run_cli("--confirm", "DIGEST")
        self.assertNotEqual(0, code)
        self.assertIn("--plan-file", out + err)
        self.assertEqual(before, self.events())


if __name__ == "__main__":
    unittest.main()
