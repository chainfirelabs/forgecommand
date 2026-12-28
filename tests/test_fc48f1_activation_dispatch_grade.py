"""FC-48f1 (contract S4): Fleet activation never accepts a qualification record that dispatch would refuse; agent tool status and doctor count the same way."""
from __future__ import annotations

import shutil
import unittest
from dataclasses import replace
from datetime import timedelta

from forgecommand import doctor
from forgecommand.environment_contracts import FleetManifest
from forgecommand.errors import ConfigurationError
from forgecommand.fleet_lifecycle import FleetLifecycle
from forgecommand.database import CURRENT_SCHEMA_VERSION, read_only_connection

from tests.test_fc48c_dispatch_agent_tool import PROGRAM_V1, PROGRAM_V2, VERSION_1, VERSION_2, AcpDispatchWorld, tool_of
from tests.test_fc48c_dispatch_agent_tool import setUpModule as _setup_module  # noqa: F401
from tests.test_qualified_dispatch import OTHER_BUILD


class DispatchGradeActivationTests(AcpDispatchWorld):
    def tool(self, payload: bytes = PROGRAM_V1, version: str = VERSION_1) -> dict:
        return tool_of(version, payload)

    def seed(self, *records: dict) -> list[dict]:
        """Append the Fleet and the records (no activation); returns the snapshot references that name them."""
        ledger = self.controller.contract_ledger
        self.manifest = ledger.append_fleet(FleetManifest.from_object(self.fleet_payload()), actor="operator-one", reason="fixture")
        refs = []
        for index, options in enumerate(records):
            record = self.record(self.manifest.digest, **{"qid": f"qualification-{index + 1}", **options})
            ledger.append_qualification(record, actor="operator-one", reason="fixture")
            if options.get("result", "PASS") == "PASS":
                refs.append({"qualification_id": record.envelope.object_id, "payload_sha256": record.digest})
        return refs

    def stored(self, payload: bytes = PROGRAM_V1, version: str = VERSION_1):
        source = self.source_dir / "source-copy"
        source.write_bytes(payload)
        source.chmod(0o755)
        return self.store.store(source, adapter_id=self.tool()["adapter_id"], version=version)

    def refused(self, refs: list[dict], *words: str) -> None:
        before = self.controller.db.query("SELECT COUNT(*) c FROM fleet_activation_events")[0]["c"]
        with self.assertRaises(ConfigurationError) as caught:
            self.controller.fleet_lifecycle.plan_activation(fleet_id="fleet-one", qualification_snapshot=refs)
        message = str(caught.exception)
        for word in ("qualification-1", "Requalify", *words):
            self.assertIn(word, message)
        self.assertEqual(before, self.controller.db.query("SELECT COUNT(*) c FROM fleet_activation_events")[0]["c"], "nothing was activated")

    def test_a_stale_controller_build_is_refused(self) -> None:
        self.stored()
        self.refused(self.seed({"build": OTHER_BUILD, "agent_tool": self.tool()}), "QUALIFICATION_CONTROLLER_BUILD_MISMATCH")

    def test_an_acp_record_without_an_agent_tool_is_refused(self) -> None:
        self.refused(self.seed({}), "AGENT_TOOL_UNRECORDED")

    def test_a_missing_stored_copy_is_refused(self) -> None:
        self.refused(self.seed({"agent_tool": self.tool()}), "AGENT_TOOL_COPY_MISSING")

    def test_a_changed_stored_copy_is_refused(self) -> None:
        stored = self.stored()
        stored.program.chmod(0o700)
        stored.program.write_bytes(PROGRAM_V1 + b"# tampered\n")
        self.refused(self.seed({"agent_tool": self.tool()}), "AGENT_TOOL_COPY_CHANGED")

    def test_a_later_fail_with_the_same_tool_is_refused(self) -> None:
        self.stored()
        refs = self.seed({"agent_tool": self.tool()}, {"agent_tool": self.tool(), "result": "FAIL", "observed": self.now - timedelta(minutes=10)})
        self.refused(refs, "NO_FRESH_EXACT_QUALIFICATION")

    def test_a_later_fail_with_another_tool_does_not_block(self) -> None:
        self.stored()
        refs = self.seed({"agent_tool": self.tool()}, {"agent_tool": self.tool(PROGRAM_V2, VERSION_2), "result": "FAIL", "observed": self.now - timedelta(minutes=10)})
        plan = self.controller.fleet_lifecycle.plan_activation(fleet_id="fleet-one", qualification_snapshot=refs)
        self.assertEqual(refs, plan["qualification_snapshot"])

    def test_a_dispatch_grade_snapshot_activates_explicitly_and_implicitly(self) -> None:
        self.stored()
        refs = self.seed({"agent_tool": self.tool()})
        life = self.controller.fleet_lifecycle
        self.assertEqual(refs, life.plan_activation(fleet_id="fleet-one", qualification_snapshot=refs)["qualification_snapshot"])
        self.assertEqual(refs, life.plan_activation(fleet_id="fleet-one")["qualification_snapshot"])

    def test_the_implicit_snapshot_never_chooses_a_record_dispatch_refuses(self) -> None:
        self.seed({"build": OTHER_BUILD, "agent_tool": self.tool()})
        with self.assertRaises(ConfigurationError) as caught:
            self.controller.fleet_lifecycle.plan_activation(fleet_id="fleet-one")
        self.assertIn("requires fresh PASS qualification", str(caught.exception))

    def test_without_a_dispatch_grade_check_activation_fails_closed(self) -> None:
        self.stored()
        refs = self.seed({"agent_tool": self.tool()})
        bare = FleetLifecycle(self.controller.db, self.controller.contract_ledger, audit=self.controller.db.audit, controller_version="test", policy_version="test")
        with self.assertRaises(ConfigurationError) as caught:
            bare.plan_activation(fleet_id="fleet-one", qualification_snapshot=refs)
        self.assertIn("DISPATCH_GRADE_CHECK_UNAVAILABLE", str(caught.exception))

    def report(self):
        with read_only_connection(self.controller.settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            return doctor.agent_tool_report(connection, replace(self.controller.settings, omp_executable=str(self.source)))

    def test_status_counts_a_dispatch_grade_record_and_not_a_stale_build_one(self) -> None:
        self.qualify()
        self.assertEqual(1, len(self.report().active))
        # The release changed after activation: the record is bound to a build the controller no longer is, so dispatch refuses it and it is not counted.
        from forgecommand import build_identity
        build_identity.controller_build.cache_clear()
        from unittest.mock import patch
        with patch("forgecommand.build_identity.compute_build_digest", return_value=OTHER_BUILD):
            build_identity.controller_build.cache_clear()
            self.assertEqual([], self.report().active)
        build_identity.controller_build.cache_clear()

    def test_a_broken_copy_is_still_listed_with_its_problem(self) -> None:
        stored = self.qualify()
        stored.directory.chmod(0o700)
        shutil.rmtree(stored.directory)
        active = self.report().active
        self.assertEqual([False], [item["copy_intact"] for item in active])


if __name__ == "__main__":
    unittest.main()
