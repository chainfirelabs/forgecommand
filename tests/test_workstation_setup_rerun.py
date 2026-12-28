from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from forgecommand.errors import ConfigurationError
from forgecommand.workstation_setup import (
    apply, deployment_profile, envelope, inspect, payload_sha256, plan, rollback,
)

_OMP = {"omp_executable": "/opt/omp/bin/omp", "omp_configuration_root": "/opt/omp/config"}


def _go(planned, **kw):
    return apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"], **kw)


class SetupRerunTests(unittest.TestCase):
    def _inspection(self, base: Path):
        return inspect(deployment_profile(), **_OMP, config_root=base / "config", state_root=base / "state", repository_roots=[],
                       launcher_path=base / "bin" / "launch", unit_path=base / ".config/systemd/user/forge.service",
                       env={"HOME": str(base)})

    def _clean(self, base: Path):
        return _go(plan(self._inspection(base), mode="CLEAN"))

    def test_repair_is_rerunnable_after_target_changes_and_rolls_back_to_first_result(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            base = Path(t); self._clean(base)
            target = base / "config" / "controller.json"
            good = target.read_bytes()
            target.write_text("edit-one\n")
            first = plan(self._inspection(base), mode="REPAIR")
            self.assertEqual([m["path"] for m in first["payload"]["mutations"]], [str(target)])
            self.assertEqual(len(first["payload"]["unchanged"]), 7)   # eight managed files since FC-46l
            r1 = _go(first)
            self.assertEqual(target.read_bytes(), good)
            target.write_text("edit-two\n")
            second = plan(self._inspection(base), mode="REPAIR")
            self.assertNotEqual(first["payload"]["mutations"][0]["backup"], second["payload"]["mutations"][0]["backup"])
            r2 = _go(second)
            b1, b2 = (Path(p["payload"]["mutations"][0]["backup"]) for p in (first, second))
            self.assertEqual(b1.read_text(), "edit-one\n"); self.assertEqual(b2.read_text(), "edit-two\n")
            self.assertEqual(rollback(second, r2["record"], confirmation=r2["record"]["payload_sha256"])["status"], "ROLLED_BACK")
            self.assertEqual(target.read_text(), "edit-two\n")
            self.assertEqual(b1.read_text(), "edit-one\n")

    def test_unchanged_targets_are_skipped_without_backup(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            base = Path(t); self._clean(base)
            planned = plan(self._inspection(base), mode="REPAIR")
            self.assertEqual(planned["payload"]["mutations"], [])
            self.assertEqual(len(planned["payload"]["unchanged"]), 8)
            self.assertEqual(_go(planned)["status"], "APPLIED")
            self.assertEqual(list((base / "state/setup/backups").glob("*")) if (base / "state/setup/backups").exists() else [], [])

    def test_conflicting_backup_fails_closed_and_rolls_back(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            base = Path(t); self._clean(base)
            target = base / "config" / "controller.json"
            target.write_text("edit\n")
            planned = plan(self._inspection(base), mode="REPAIR")
            backup = Path(planned["payload"]["mutations"][0]["backup"])
            backup.parent.mkdir(parents=True, exist_ok=True); backup.write_text("different\n")
            with self.assertRaises(ConfigurationError):
                _go(planned)
            self.assertEqual(target.read_text(), "edit\n"); self.assertEqual(backup.read_text(), "different\n")

    def test_injected_failure_mid_apply_rolls_back_repair(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            base = Path(t); self._clean(base)
            targets = [base / "config" / "controller.json", base / "config" / "policies.json"]
            for item in targets: item.write_text("edit\n")
            planned = plan(self._inspection(base), mode="REPAIR")
            self.assertEqual(len(planned["payload"]["mutations"]), 2)
            with self.assertRaises(ConfigurationError):
                _go(planned, fail_after=2)
            for item in targets: self.assertEqual(item.read_text(), "edit\n")

    def test_old_format_plan_still_validates_applies_and_rolls_back(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            base = Path(t); self._clean(base)
            (base / "config" / "controller.json").write_text("edit\n")
            legacy_payload = plan(self._inspection(base), mode="REPAIR", _legacy=True)["payload"]
            self.assertNotIn("scope", legacy_payload)
            legacy = envelope("WorkstationSetupPlan", "plan-" + payload_sha256(legacy_payload)[:24], legacy_payload)
            self.assertEqual(len(legacy["payload"]["mutations"]), 7)   # every managed file but the routing policy, which is written only when missing
            self.assertRegex(Path(legacy["payload"]["mutations"][0]["backup"]).name, r"^[0-9a-f]{64}$")
            record = _go(legacy)["record"]
            self.assertEqual(rollback(legacy, record, confirmation=record["payload_sha256"])["status"], "ROLLED_BACK")
            self.assertEqual((base / "config" / "controller.json").read_text(), "edit\n")

    def test_service_scope_writes_missing_launcher_and_unit_and_leaves_config_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            base = Path(t); self._clean(base)
            launcher, unit = base / "bin" / "launch", base / ".config/systemd/user/forge.service"
            launcher.unlink(); unit.unlink()
            config = {p: p.read_bytes() for p in (base / "config").rglob("*") if p.is_file()}
            (base / "config" / "controller.json").write_text("operator-owned\n"); config[base / "config" / "controller.json"] = b"operator-owned\n"
            planned = plan(self._inspection(base), mode="REPAIR", scope="SERVICE")
            self.assertEqual(planned["payload"]["scope"], "SERVICE")
            self.assertEqual(sorted(m["path"] for m in planned["payload"]["mutations"]), sorted([str(launcher), str(unit)]))
            r = _go(planned)
            self.assertTrue(launcher.exists() and unit.exists())
            self.assertEqual({p: p.read_bytes() for p in (base / "config").rglob("*") if p.is_file()}, config)
            self.assertEqual(rollback(planned, r["record"], confirmation=r["record"]["payload_sha256"])["status"], "ROLLED_BACK")
            self.assertFalse(launcher.exists())
            self.assertEqual({p: p.read_bytes() for p in (base / "config").rglob("*") if p.is_file()}, config)

    def test_service_scope_replaces_differing_launcher_with_backup(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            base = Path(t); self._clean(base)
            launcher = base / "bin" / "launch"; launcher.write_text("#!/bin/sh\nold\n")
            planned = plan(self._inspection(base), mode="REPAIR", scope="SERVICE")
            self.assertEqual([m["path"] for m in planned["payload"]["mutations"]], [str(launcher)])
            _go(planned)
            self.assertEqual(Path(planned["payload"]["mutations"][0]["backup"]).read_text(), "#!/bin/sh\nold\n")

    def test_unknown_scope_or_wrong_mode_is_refused_and_tampered_scope_fails_validation(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            base = Path(t); inspection = self._inspection(base)
            with self.assertRaises(ConfigurationError): plan(inspection, mode="REPAIR", scope="CONFIG")
            with self.assertRaises(ConfigurationError): plan(inspection, mode="CLEAN", scope="SERVICE")
            self._clean(base)
            planned = plan(self._inspection(base), mode="REPAIR", scope="SERVICE")
            payload = json.loads(json.dumps(planned["payload"])); payload["scope"] = "ALL"
            forged = envelope("WorkstationSetupPlan", planned["object_id"], payload)
            with self.assertRaises(ConfigurationError): _go(forged)
            payload["scope"] = "BOGUS"
            with self.assertRaises(ConfigurationError): _go(envelope("WorkstationSetupPlan", planned["object_id"], payload))


if __name__ == "__main__":
    unittest.main()
