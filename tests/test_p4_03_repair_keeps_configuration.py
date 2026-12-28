"""P4-03: a full-scope REPAIR must not replace a configured install (endpoints, repositories); --only service and empty installs still plan."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from forgecommand import setup_wizard_steps as steps
from forgecommand.errors import ConfigurationError
from forgecommand.workstation_setup import (
    apply, deployment_profile, inspect, plan, refuse_replacing_configured_files,
)

_OMP = {"omp_executable": "/opt/agent/bin/tool", "omp_configuration_root": "/opt/agent/config"}


class RepairKeepsConfigurationTests(unittest.TestCase):
    def _inspection(self, base: Path):
        return inspect(deployment_profile(), **_OMP, config_root=base / "config", state_root=base / "state", repository_roots=[],
                       launcher_path=base / "bin" / "launch", unit_path=base / ".config/systemd/user/forge.service", env={"HOME": str(base)})

    def _install(self, base: Path) -> None:
        planned = plan(self._inspection(base), mode="CLEAN")
        apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])

    def _snapshot(self, base: Path) -> dict[str, bytes]:
        return {str(p): p.read_bytes() for p in sorted((base / "config").rglob("*")) if p.is_file()}

    def _edit(self, base: Path, name: str, change) -> None:
        path = base / "config" / name
        body = json.loads(path.read_text()); change(body); path.write_text(json.dumps(body))

    def test_endpoint_refuses_and_changes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            base = Path(t); self._install(base)
            self._edit(base, "controller.json", lambda b: b.update(inference_endpoints={"schema_version": "1.3", "endpoints": [{"endpoint_id": "model-server-1"}]}))
            before = self._snapshot(base)
            with self.assertRaises(ConfigurationError) as caught:
                refuse_replacing_configured_files(self._inspection(base))
            message = str(caught.exception)
            self.assertIn("1 configured model server endpoint", message)
            self.assertIn("setup setting", message); self.assertIn("setup endpoint", message); self.assertIn("--only service", message)
            self.assertEqual(self._snapshot(base), before)

    def test_repository_refuses(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            base = Path(t); self._install(base)
            self._edit(base, "repositories.json", lambda b: b["repositories"].update({"a": {}, "b": {}}))
            with self.assertRaisesRegex(ConfigurationError, "2 registered repositories"):
                refuse_replacing_configured_files(self._inspection(base))

    def test_unreadable_file_refuses(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            base = Path(t); self._install(base)
            (base / "config" / "repositories.json").write_text("not json")
            with self.assertRaisesRegex(ConfigurationError, "cannot be read"):
                refuse_replacing_configured_files(self._inspection(base))

    def test_empty_install_still_repairs(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            base = Path(t); self._install(base)
            refuse_replacing_configured_files(self._inspection(base))
            self.assertEqual(plan(self._inspection(base), mode="REPAIR")["payload"]["scope"], "ALL")

    def test_service_only_plans_with_endpoints_present(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            base = Path(t); self._install(base)
            self._edit(base, "controller.json", lambda b: b.update(inference_endpoints={"schema_version": "1.3", "endpoints": [{"endpoint_id": "model-server-1"}]}))
            (base / "bin" / "launch").unlink()
            planned = plan(self._inspection(base), mode="REPAIR", scope="SERVICE")
            self.assertEqual(planned["payload"]["scope"], "SERVICE")
            self.assertEqual(len(planned["payload"]["mutations"]), 1)

    def test_wizard_texts_name_guided_commands(self) -> None:
        for text in (steps._EXISTING_INSTALL,):
            self.assertIn("setup setting", text); self.assertIn("setup endpoint", text)
            self.assertNotIn("--mode REPAIR", text)


if __name__ == "__main__":
    unittest.main()
