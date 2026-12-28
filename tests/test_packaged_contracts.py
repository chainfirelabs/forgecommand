"""The packaged workstation profile template and the contract examples equal their canonical sources and validate."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from forgecommand.environment_contracts import EnvironmentSpec, FleetManifest, ManualPublicationRecord, QualificationRecord


class PackagedContractTests(unittest.TestCase):
    def test_packaged_workstation_inputs_match_canonical_sources_and_validate(self) -> None:
        repository = Path(__file__).resolve().parents[1]
        profile = repository / "src/forgecommand/contracts/workstation-profile-v1.template.json"
        canonical_profile = repository / "config/deployment-profiles/workstation-v1.template.json"
        self.assertEqual(profile.read_bytes(), canonical_profile.read_bytes())
        examples = ("environment-spec.json", "fleet-manifest.json", "manual-publication-record.json", "qualification-record.json")
        for name in examples:
            self.assertEqual(
                (repository / "src/forgecommand/contracts/v1" / name).read_bytes(),
                (repository / "examples/v1" / name).read_bytes(),
            )
        EnvironmentSpec.from_object(json.loads((repository / "examples/v1/environment-spec.json").read_text()))
        FleetManifest.from_object(json.loads((repository / "examples/v1/fleet-manifest.json").read_text()))
        QualificationRecord.from_object(json.loads((repository / "examples/v1/qualification-record.json").read_text()))
        ManualPublicationRecord.from_object(json.loads((repository / "examples/v1/manual-publication-record.json").read_text()))


if __name__ == "__main__":
    unittest.main()
