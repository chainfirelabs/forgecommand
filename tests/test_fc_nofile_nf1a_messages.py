"""FC-NOFILE NF1a: person-facing text names a guided command or Admin page action, never a configuration file to edit."""
from __future__ import annotations

import inspect
import unittest

from forgecommand import doctor, operator_commands, qualification_run, service_restart, setup_wizard_steps


class GuidedMessageTests(unittest.TestCase):
    def test_no_model_next_step_names_endpoint_add(self) -> None:
        text = operator_commands.NO_MODEL_NEXT_STEP
        self.assertIn("forgecommand setup endpoint add", text)
        self.assertIn("Admin page: Models, Add", text)
        self.assertNotIn("controller.json", text)

    def test_wizard_policy_refusals_name_endpoint_add(self) -> None:
        source = inspect.getsource(setup_wizard_steps)
        self.assertNotIn("update inference_network_policy in controller.json", source)
        self.assertIn("--private-target ADDRESS", source)

    def test_doctor_policy_fixes_name_endpoint_add(self) -> None:
        source = inspect.getsource(doctor)
        self.assertNotIn("in controller.json for it", source)
        self.assertNotIn("to inference_network_policy in controller.json", source)
        self.assertIn("--plain-http-statement \\\"<a sentence saying you accept unencrypted traffic to this server>", source)
        self.assertIn("--fingerprint SHA256", source)

    def test_qualification_not_answering_names_endpoint_list(self) -> None:
        source = inspect.getsource(qualification_run)
        self.assertIn("forgecommand setup endpoint list", source)
        self.assertNotIn("check its address in config/controller.json", source)

    def test_remote_swap_context_line_says_that_machine(self) -> None:
        telemetry = {"oom": False, "restart_count": 0, "latency_ms": 1, "swap_delta_bytes": 99}
        policy = {"max_restarts": 0, "max_latency_ms": 10, "max_swap_delta_bytes": 1}
        detail = {"host_context": {"swap_out_bytes_delta": 7}}
        remote = qualification_run.telemetry_violations(telemetry, policy, detail, "machine-a")
        local = qualification_run.telemetry_violations(telemetry, policy, detail, None)
        self.assertIn("that machine's swap-out", remote[-1])
        self.assertIn("this machine's swap-out", local[-1])

    def test_service_restart_names_worker_setup(self) -> None:
        source = inspect.getsource(service_restart)
        self.assertIn("forgecommand-worker setup", source)
        self.assertNotIn("(owned by root) must list it", source)


if __name__ == "__main__":
    unittest.main()
