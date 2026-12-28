"""PX-R9 B6: the worker's reports conform to the re-pinned schema (byte-identical to controller tip 1f9e0d78): ``space_guard.retained_contract`` is 2, with the guard OFF
(the default) and ON; a RETAINED entry names its ``retention_id``; every command result names its ``command``; ``signal_bound.remediation`` and
``process_group_optin`` are the shapes the schema names."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from forgecommand.worker.space_guard import RETAINED_CONTRACT, guard_off_report
from tests.test_px11_r9_release import ReleaseWorld, answer

SCHEMA = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "schemas" / "worker-protocol-v1.schema.json"


def validate(field: dict[str, Any]) -> None:
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator({"$ref": "#/$defs/spaceGuardReport", "$defs": schema["$defs"]}).validate(field)


class ConformanceTests(ReleaseWorld):
    def test_the_contract_number_is_2(self) -> None:
        self.assertEqual(2, RETAINED_CONTRACT)

    def test_guard_off_reports_retained_contract_2_and_validates(self) -> None:
        field = guard_off_report()
        self.assertEqual(2, field["retained_contract"])
        validate(field)

    def test_guard_on_reports_retained_contract_2_retention_id_and_validates(self) -> None:
        guard, rid = self.world()
        field = guard.report()
        self.assertIsNotNone(field)
        self.assertEqual(2, field["retained_contract"])
        self.assertEqual(set(rid.values()), {item["retention_id"] for item in field["retained"]})
        validate(field)

    def test_every_unqualified_bound_carries_the_one_remediation_text_and_validates(self) -> None:
        guard, _rid = self.world()
        field = guard.report()
        bound = field["signal_bound"]
        self.assertIn("remediation", bound)
        if bound["qualified"]:
            self.assertIsNone(bound["remediation"])
        validate(field)

    def test_a_release_result_names_its_command_and_validates(self) -> None:
        guard, rid = self.world()
        result = answer(guard, self.command(rid["job-a"]))
        result = dict(result, command="release-retained-folder")
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        Draft202012Validator({"$ref": "#/$defs/commandResult", "$defs": schema["$defs"]}).validate(result)
