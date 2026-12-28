"""FC-46i: `forgecommand fleet release-hold E@M --plan` says it reads the machine's report; a plain endpoint's plan says it observes the server.

Self-contained: the controller's intent service is replaced by a stand-in that only validates and returns a digest, so nothing reads a database, a machine or a network.  The plan prints
JSON through ``cli.emit``, which the test captures.
"""
from __future__ import annotations

import argparse
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.remote_identity import REPORT_VALID_SECONDS

from forgecommand import cli

DIGEST = "ab" * 32


class _Spec:
    def validate(self, endpoint_id: str, payload: dict) -> None:
        return None


class _Service:
    specs = {"fleet.release_hold": _Spec()}

    def precondition(self, intent: str, subject: str, payload: dict) -> dict:
        return {"precondition_digest": DIGEST}


def plan(endpoint_id: str) -> tuple[int, dict]:
    emitted: list[dict] = []
    arguments = argparse.Namespace(endpoint_id=endpoint_id, plan=True, confirm=None)
    with patch.object(cli, "_controller_intents", return_value=(_Service(), Path("/nonexistent"))), patch.object(cli, "emit", emitted.append):
        code = cli._run_release_hold(arguments, object())
    return code, emitted[0]


class ReleaseHoldPlanWordsTests(unittest.TestCase):
    def test_a_machine_endpoint_plan_says_the_hold_is_checked_against_the_machines_newest_report(self) -> None:
        code, body = plan("model-server-1@machine-b")
        self.assertEqual(4, code)
        self.assertEqual({"status": "PLAN", "endpoint_id": "model-server-1@machine-b", "precondition_digest": DIGEST}, {key: body[key] for key in ("status", "endpoint_id", "precondition_digest")})
        text = " ".join(body["lines"])
        self.assertIn("The machine's newest report is read now.", text)
        # FC-HYG2c: the plan names every condition `_release_machine_hold` checks: arrival after the hold, the age limit (from the same constant), the Fleet and the baseline.
        self.assertIn("arrived after the hold was set", text)
        self.assertIn(f"no more than {REPORT_VALID_SECONDS // 60} minutes old", text)
        self.assertIn("the active Fleet qualified", text)
        self.assertIn("the machine's own tested baseline", text)
        self.assertNotIn("run lock", text)
        self.assertIn("Releasing qualifies nothing, stops no running work and changes no configuration.", body["lines"])

    def test_a_plain_endpoint_plan_says_the_server_is_observed_again(self) -> None:
        code, body = plan("model-server-1")
        self.assertEqual(4, code)
        text = " ".join(body["lines"])
        self.assertIn("The server is observed again now, under the endpoint's run lock", text)
        self.assertNotIn("newest report", text)


if __name__ == "__main__":
    unittest.main()
