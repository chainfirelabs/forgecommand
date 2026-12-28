"""The human output of `agent-tool status`, `qualify` and `rollback --plan`: each fact once, counts as words, thousands separators, plain labels."""
from __future__ import annotations

import unittest
from unittest import mock

from forgecommand import cli, render

DIGEST = "4b1247d29c49" + "0" * 52
REMEDIATION = "Qualify the agent tool: run `forgecommand agent-tool qualify`. Nothing is switched until a person says yes."
LONG_MESSAGE = ("Role 'implementation' is not required by Fleet 'fleet-one' with the built-in suite forgecommand-quick (the manifest requires quick-suite/1 for it). "
                "A record may only cover roles and a suite the manifest requires, and `qualification run` can only produce records of the built-in suite. "
                "Next: draft a new record for the roles the manifest requires, then run `forgecommand qualification run` again to check it.")


def status_result() -> dict:
    return {"schema_version": "1.0", "status": "DEGRADED", "exit_code": 1, "active_fleet": True, "active_fleet_note": None,
            "active_tools": [{"adapter_id": "omp-acp", "version": "example-agent/2.0", "digest": DIGEST, "short_digest": DIGEST[:12],
                              "held_by": ["controller"], "copy_intact": True, "copy_problem": None}],
            "candidate": {"check_id": "agent_tool.candidate", "status": "DEGRADED", "reason": "The configured agent tool is available, not qualified.",
                          "remediation": REMEDIATION, "evidence": {"source_digest": "17784dbf259c" + "0" * 52}},
            "container_client_endpoints": []}


def plan_result() -> dict:
    return {"fleet_id": "fleet-one", "manifest_digest": "c5" * 32, "head": {"event_id": "activation-two", "payload_sha256": "dc" * 32},
            "controller_head": {"event_id": "activation-two", "payload_sha256": "dc" * 32},
            "selected_capability_roles": [{"capability_id": "capability-one", "role": "implementation"}], "deployment_profile_id": "profile-one",
            "resource_snapshot": {"capability-one": {"endpoint_id": "local-primary", "resource_profile": "local-gpu", "context": 262144, "max_output": 16384,
                                                     "slots": 1, "tier": "terra", "max_risk": "HIGH", "roles": ["implementation"], "tools": ["acp"]}},
            "qualification_snapshot": [], "network_posture": {"network": "LOOPBACK", "tls": False, "auth": "LOCAL_ADMIN", "lan_http_acknowledgement_digest": None},
            "confirmation_ids": [], "plan_digest": "84" * 32, "requires_confirmation": False, "logical_only": True}


class AgentToolHumanOutputTests(unittest.TestCase):
    def rollback_text(self, plan: dict | None = None) -> str:
        return render.render(("agent-tool", "rollback"), plan or plan_result())

    def test_a_the_heading_names_the_plan_command_and_the_confirmation_lines_agree(self) -> None:
        text = self.rollback_text()
        self.assertIn("Result of `forgecommand agent-tool rollback --plan`:", text)
        self.assertIn("Confirmations needed: 1 (FLEET_ACTIVATION)", text)
        self.assertNotIn("Requires confirmation", text)
        self.assertNotIn("Confirmation ids: none", text)

    def test_a_the_confirmation_types_the_command_found_are_the_ones_listed(self) -> None:
        with mock.patch.object(cli, "rollback_confirmation_types", return_value=["FLEET_ACTIVATION", "LAN_HTTP_DATA_BOUNDARY"]):
            text = self.rollback_text()
        self.assertIn("Confirmations needed: 2 (FLEET_ACTIVATION, LAN_HTTP_DATA_BOUNDARY)", text)

    def test_b_counts_are_words(self) -> None:
        text = self.rollback_text()
        self.assertIn("no confirmation ids", text)
        named = self.rollback_text({**plan_result(), "confirmation_ids": ["confirm-one"]})
        self.assertIn("1 confirmation id", named)
        self.assertNotIn("(s)", text + named)

    def test_c_thousands_separators(self) -> None:
        text = self.rollback_text()
        self.assertIn("Context: 262,144", text)
        self.assertIn("Max output: 16,384", text)

    def test_d_plain_labels(self) -> None:
        text = self.rollback_text()
        self.assertIn("TLS: no", text)
        self.assertIn("LAN HTTP acknowledgement digest: none", text)
        self.assertIn("Capability capability-one:", text)
        self.assertNotIn("Capability-one", text)
        self.assertIn("Max risk: high", text)
        self.assertNotIn("HIGH", text)

    def test_e_status_shows_the_digest_and_the_next_step_once(self) -> None:
        text = render.render(("agent-tool", "status"), status_result())
        self.assertNotIn("Short digest", text)
        self.assertEqual(1, text.count("4b1247d29c49"), text)
        self.assertEqual(1, text.count("run `forgecommand agent-tool qualify`"), text)
        self.assertNotIn("What to do next", text)

    def test_f_the_qualify_message_is_not_cut(self) -> None:
        text = render.render(("agent-tool", "qualify"), {"job_id": "rj-1", "state": "FAILED", "message": LONG_MESSAGE, "agent_tools": []})
        self.assertIn(LONG_MESSAGE, text)
        self.assertNotIn("...", text)


if __name__ == "__main__":
    unittest.main()
