"""P4-05: ``setup endpoint network`` shows and changes the inference network policy (plan, then confirm); a temporary root, no network, no live controller."""
from __future__ import annotations

import hashlib
import unittest

from forgecommand.inference_policy import MAX_TARGETS

from tests.test_setup_endpoint import LAN, STATEMENT, World

PIN_HOST = "192.168.60.5"
PIN = "a" * 64


class Network(World):
    def net(self, *words: str) -> tuple[int, dict]:
        return self.run_cli("setup", "endpoint", "network", *words)

    def pinned(self) -> None:
        body = self.body()
        body["inference_network_policy"] = {"private_targets": [LAN, PIN_HOST], "allow_plain_http": True, "acknowledgement": hashlib.sha256(STATEMENT.encode()).hexdigest(),
                                            "insecure_network": True, "tls": [{"address": PIN_HOST, "port": 8443, "mode": "pinned", "pin_sha256": PIN}]}
        self.write(body)

    def refusal(self, code: str, *words: str) -> dict:
        before = self.config.read_bytes()
        status, result = self.net(*words)
        self.assertEqual(1, status, result)
        self.assertEqual(f"SETUP_ENDPOINT_{code}", result["error"]["code"], result)
        for word in ("Nothing was changed.", "Next:"):
            self.assertIn(word, result["error"]["message"])
        self.assertEqual(before, self.config.read_bytes())
        return result

    def test_show_lists_targets_pins_plain_http_and_users(self) -> None:
        self.lan()
        self.pinned()
        body = self.body()
        body["inference_endpoints"] = self.body().get("inference_endpoints") or {}
        before = self.config.read_bytes()
        status, shown = self.net("--show")
        self.assertEqual(0, status, shown)
        self.assertEqual([LAN, PIN_HOST], [item["target"] for item in shown["private_targets"]])
        self.assertEqual([{"address": PIN_HOST, "port": 8443, "mode": "pinned", "pin_sha256": PIN, "ca_pem_sha256": None, "machine_id": None, "used_by": []}], shown["tls"])
        self.assertTrue(shown["allow_plain_http"])
        self.assertTrue(shown["acknowledgement_held"])
        self.assertEqual(before, self.config.read_bytes())

    def test_show_names_the_endpoints_that_use_an_address(self) -> None:
        self.lan()
        status, shown = self.net("--show")
        self.assertEqual(0, status, shown)
        self.assertEqual(["lan-model"], shown["private_targets"][0]["used_by"])
        self.assertEqual(["lan-model"], shown["plain_http_used_by"])

    def test_show_with_no_policy_says_loopback_only(self) -> None:
        status, shown = self.net("--show")
        self.assertEqual(0, status, shown)
        self.assertEqual("none", shown["policy"])

    def test_remove_target_plan_then_confirm_removes_target_and_pin(self) -> None:
        self.pinned()
        before = self.config.read_bytes()
        status, plan = self.net("--remove-target", PIN_HOST, "--plan")
        self.assertEqual(4, status, plan)
        self.assertEqual(before, self.config.read_bytes())
        self.assertTrue(any("--clear-plain-http" in note for note in plan["notes"]), plan["notes"])
        status, wrong = self.net("--remove-target", PIN_HOST, "--confirm", "0" * 64)
        self.assertEqual(1, status, wrong)
        self.assertEqual("SETUP_ENDPOINT_CHANGED", wrong["error"]["code"])
        self.assertEqual(before, self.config.read_bytes())
        status, done = self.net("--remove-target", PIN_HOST, "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        policy = self.body()["inference_network_policy"]
        self.assertEqual([LAN], policy["private_targets"])
        self.assertNotIn("tls", policy)
        self.assertTrue(policy["allow_plain_http"])
        self.assertIn("record", done)
        self.assertTrue(any("reads config/controller.json again" in line for line in done["next"]))

    def test_remove_target_in_use_is_refused_naming_the_endpoint_and_remove(self) -> None:
        self.lan()
        result = self.refusal("IN_USE", "--remove-target", LAN, "--plan")
        self.assertIn("'lan-model'", result["error"]["message"])
        self.assertIn("setup endpoint remove lan-model", result["error"]["message"])

    def test_remove_target_unknown_is_refused(self) -> None:
        self.pinned()
        self.refusal("UNKNOWN_TARGET", "--remove-target", "192.168.99.9", "--plan")

    def test_removing_the_last_target_removes_the_section(self) -> None:
        body = self.body()
        body["inference_network_policy"] = {"private_targets": [LAN]}
        self.write(body)
        status, plan = self.net("--remove-target", LAN, "--plan")
        self.assertEqual(4, status, plan)
        status, done = self.net("--remove-target", LAN, "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertNotIn("inference_network_policy", self.body())

    def test_statement_replaces_the_acknowledgement(self) -> None:
        self.lan()
        new = "I accept unencrypted traffic to my model servers on this network"
        status, plan = self.net("--statement", new, "--plan")
        self.assertEqual(4, status, plan)
        self.assertTrue(any("replaces the earlier agreement" in note and "not stored" in note for note in plan["notes"]), plan["notes"])
        status, done = self.net("--statement", new, "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        policy = self.body()["inference_network_policy"]
        self.assertEqual(hashlib.sha256(new.encode()).hexdigest(), policy["acknowledgement"])
        self.assertNotIn(new, self.config.read_text())
        self.refusal("UNCHANGED", "--statement", new, "--plan")
        self.refusal("STATEMENT", "--statement", "  ", "--plan")

    def test_clear_plain_http_when_unused(self) -> None:
        self.pinned()
        status, plan = self.net("--clear-plain-http", "--plan")
        self.assertEqual(4, status, plan)
        status, done = self.net("--clear-plain-http", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        policy = self.body()["inference_network_policy"]
        self.assertFalse(policy["allow_plain_http"])
        self.assertFalse(policy["insecure_network"])
        self.assertNotIn("acknowledgement", policy)
        self.assertEqual([LAN, PIN_HOST], policy["private_targets"])
        self.refusal("UNCHANGED", "--clear-plain-http", "--plan")

    def test_clear_plain_http_refused_while_a_server_uses_it(self) -> None:
        self.lan()
        result = self.refusal("IN_USE", "--clear-plain-http", "--plan")
        self.assertIn("setup endpoint remove lan-model", result["error"]["message"])

    def test_an_invalid_policy_is_refused_before_anything_changes(self) -> None:
        body = self.body()
        body["inference_network_policy"] = {"private_targets": ["8.8.8.8"]}
        self.write(body)
        before = self.config.read_bytes()
        status, result = self.net("--clear-plain-http", "--plan")
        self.assertEqual(1, status, result)
        self.assertEqual(before, self.config.read_bytes())

    def test_the_full_policy_refusal_names_the_remove_command(self) -> None:
        body = self.body()
        body["inference_network_policy"] = {"private_targets": [f"192.168.{n // 200}.{n % 200 + 1}" for n in range(MAX_TARGETS)]}
        self.write(body)
        result = self.refused("POLICY", "extra", "http://192.168.200.9:8000/v1", "--private-target", "192.168.200.9", "--plain-http-statement", STATEMENT)
        message = result["error"]["message"]
        self.assertIn("setup endpoint network --show", message)
        self.assertIn("--remove-target ADDRESS --plan", message)
        self.assertNotIn("by hand", message)


if __name__ == "__main__":
    unittest.main()
