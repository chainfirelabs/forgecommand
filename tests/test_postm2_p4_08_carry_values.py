"""Audit P4-08: options a person set on the release with Helm are carried by the setup wizard's upgrades, or refused plainly when they conflict with a value the wizard chose.

Fakes only (the fake kubectl and helm of the FC-41.4a3a module); nothing reaches a cluster, a registry or a port.
"""
from __future__ import annotations

import json
import stat
import unittest
from collections.abc import Sequence
from pathlib import Path

from forgecommand import setup_kubernetes as sk
from forgecommand.setup_wizard import WizardError
from tests import test_fc414a3a_setup_kubernetes as k

HAND = {"listener": {"enabled": True}, "backup": {"enabled": True, "schedule": "17 3 * * *"}}
WORDS = "These options were set on the release with Helm, not by this setup, and are kept:"


class Carry(k.UpgradeBase):
    def hand(self, values: dict) -> None:
        self.put("hand_values.json", json.dumps(values))

    def carried(self) -> dict:
        return json.loads((self.fake / "carried_seen.json").read_text())

    def assert_carried(self, call: list[str], out: str) -> None:
        files = [call[index + 1] for index, word in enumerate(call) if word == "-f"]
        self.assertEqual([str(self.state / "values.upgrade.yaml"), str(self.state / "values.carried.yaml")], files)       # the wizard's file first, so the carried values win
        seen = self.carried()
        self.assertEqual(0o600, seen["mode"])
        self.assertEqual(HAND, seen["values"])
        self.assertIn(WORDS, out)
        self.assertIn("listener.enabled = true", out)
        self.assertIn("backup.enabled = true", out)
        self.assertIn("backup.schedule = 17 3 * * *", out)
        self.assertLess(out.index(WORDS), out.index(" ".join(sk._quote(part) for part in call)))  # noqa: SLF001 - the shown command uses the module quoting; said before the command is shown and confirmed
        self.assertFalse((self.state / "values.carried.yaml").exists())
        saved = json.loads((self.state / "values.yaml").read_text())
        self.assertFalse(saved["listener"]["enabled"])
        self.assertNotIn("backup", saved)

    def test_an_image_upgrade_carries_the_hand_set_options_in_a_second_file(self) -> None:
        self.hand(HAND)
        _code, out, _err = self.rerun()
        (call,) = self.upgrades()
        self.assert_carried(call, out)
        self.assertEqual(k.NEW_DIGEST, json.loads((self.state / "values.yaml").read_text())["image"]["digest"])

    def test_no_hand_set_option_means_no_second_file_and_no_extra_words(self) -> None:
        _code, out, _err = self.rerun()
        (call,) = self.upgrades()
        self.assertEqual(1, call.count("-f"))
        self.assertNotIn("were set on the release with Helm", out)
        self.assertFalse((self.fake / "carried_seen.json").exists())

    def test_the_migration_subtree_of_the_last_upgrade_is_not_carried(self) -> None:
        self.hand({"migration": {"planDigest": "d" * 64}})
        self.rerun()
        (call,) = self.upgrades()
        self.assertEqual(1, call.count("-f"))

    def test_a_wizard_value_changed_by_hand_refuses_before_anything_is_paused_or_upgraded(self) -> None:
        self.hand({"workerListener": {"enabled": True}, "image": {"digest": "sha256:" + "9" * 64}})
        code, out, err = self.rerun()
        self.assertEqual(1, code)
        text = out + err
        self.assertIn("workerListener.enabled (release: true; this setup: false)", text)
        self.assertIn("image.digest (release: sha256:" + "9" * 64, text)
        self.assertIn("Nothing was paused, stopped or changed", text)
        self.assertIn(f"helm --kube-context dev-context upgrade forgecommand {self.chart} --namespace forge --reuse-values -f {self.state / 'values.yaml'}", text)
        self.assertEqual([], self.upgrades())
        self.assertEqual([], [call for call in self.programs("kubectl") if call[-1:] in (["pause"], ["drain"]) or "scale" in call or "run" in call or "rollout" in call])
        self.assertEqual(self.before, (self.state / "values.yaml").read_text())
        self.assertFalse((self.state / "values.carried.yaml").exists())

    def test_a_failed_upgrade_still_removes_the_carried_file(self) -> None:
        self.hand(HAND)
        self.put("helm_fail", "1")
        self.rerun()
        self.assertFalse((self.state / "values.carried.yaml").exists())
        self.assertEqual(self.before, (self.state / "values.yaml").read_text())


class CarryReconfigureAndRepair(k.Case):
    CONFIRM = ("cluster-context", "cluster-namespace", "cluster-release", "cluster-host-action")

    def setUp(self) -> None:
        super().setUp()
        self.kube = str(Path(self.tmp.name) / "kube")
        self.run_setup(self.answers(confirm=("cluster-context", "cluster-namespace")))      # writes the stamp and values, stops at the install's yes
        self.put("sts_stamp", json.loads((self.state / "release-stamp.json").read_text())["stamp"])
        self.put("release", "deployed")
        (self.fake / "argv.log").unlink()
        self.put("pod_rc", "1")

    def go(self, pending: str | None = None, *, inputs: dict | None = None):  # type: ignore[no-untyped-def]
        if pending is not None:
            self.put("pending", pending)
        return self.run_setup(self.answers(confirm=self.CONFIRM, inputs=inputs), attach=lambda argv, env: 0, kubeconfig=self.kube)

    def hand(self, values: dict) -> None:
        self.put("hand_values.json", json.dumps(values))

    def test_a_reconfigure_carries_the_hand_set_options(self) -> None:
        self.hand(HAND)
        inputs = {"cluster-host-action": {"model_placement": "elsewhere", "worker_names": "10.0.0.20", "check_sandbox": "job"}}
        code, out, _err = self.go('{"pending_host_action": "reconfigure"}', inputs=inputs)
        self.assertEqual(1, code, out)
        (call,) = [c for c in self.programs("helm") if "upgrade" in c]
        files = [call[index + 1] for index, word in enumerate(call) if word == "-f"]
        self.assertEqual([str(self.state / "values.yaml"), str(self.state / "values.carried.yaml")], files)
        seen = json.loads((self.fake / "carried_seen.json").read_text())
        self.assertEqual((0o600, HAND), (seen["mode"], seen["values"]))
        self.assertIn(WORDS, out)
        self.assertLess(out.index(WORDS), out.index(" ".join(sk._quote(part) for part in call)))  # noqa: SLF001 - the shown command uses the module quoting
        saved = json.loads((self.state / "values.yaml").read_text())
        self.assertEqual("LoadBalancer", saved["workerListener"]["service"]["type"])      # the new answers are saved
        self.assertFalse(saved["listener"]["enabled"])
        self.assertNotIn("backup", saved)
        self.assertFalse((self.state / "values.carried.yaml").exists())

    def test_a_reconfigure_with_a_wizard_value_changed_by_hand_refuses_before_asking_anything(self) -> None:
        self.hand({"workerListener": {"enabled": True}})
        inputs = {"cluster-host-action": {"model_placement": "elsewhere", "worker_names": "10.0.0.20", "check_sandbox": "job"}}
        before = (self.state / "values.yaml").read_text()
        code, out, err = self.go('{"pending_host_action": "reconfigure"}', inputs=inputs)
        self.assertEqual(1, code)
        self.assertIn("workerListener.enabled (release: true; this setup: false)", out + err)
        self.assertEqual([], [c for c in self.programs("helm") if "upgrade" in c])
        self.assertEqual(before, (self.state / "values.yaml").read_text())

    def test_the_repair_of_a_failed_release_carries_the_hand_set_options(self) -> None:
        self.put("release", "failed")
        self.hand(HAND)
        code, out, _err = self.go()
        calls = [c for c in self.programs("helm") if "upgrade" in c]
        self.assertEqual(1, len(calls), (code, out))
        files = [calls[0][index + 1] for index, word in enumerate(calls[0]) if word == "-f"]
        self.assertEqual([str(self.state / "values.yaml"), str(self.state / "values.carried.yaml")], files)
        self.assertEqual(HAND, json.loads((self.fake / "carried_seen.json").read_text())["values"])
        self.assertIn(WORDS, out)
        self.assertFalse((self.state / "values.carried.yaml").exists())

    def test_a_repair_never_mistakes_an_earlier_wizard_answer_for_a_hand_set_option(self) -> None:
        self.put("release", "failed")
        self.hand({"workerListener": {"enabled": True, "names": ["10.0.0.20"], "service": {"type": "NodePort", "nodePort": 30943}}})
        self.go()
        calls = [c for c in self.programs("helm") if "upgrade" in c]
        self.assertEqual(1, len(calls))
        self.assertEqual(1, calls[0].count("-f"))


class StubCluster(sk.Cluster):
    def __init__(self, answer: tuple[int, str, str]) -> None:
        super().__init__(context="dev-context")
        self.answer = answer

    def run(self, argv: Sequence[str]) -> tuple[int, str, str]:  # noqa: ARG002 - the stub keeps the overridden signature and answers every command the same
        return self.answer


class HandSetOptionsTests(unittest.TestCase):
    def setUp(self) -> None:
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.choices = sk.Choices(namespace="forge", chart="./chart", placement="this-network", worker_names=["10.0.0.20"], worker_node_port=30943, sandbox="job",
                                  image={"repository": "team/forgecommand", "digest": "sha256:" + "b" * 64})
        self.saved = sk.build_values(self.choices, "a" * 32)
        (self.root / "values.yaml").write_text(json.dumps(self.saved))

    def options(self, live: object, code: int = 0):  # type: ignore[no-untyped-def]
        return sk.hand_set_options(StubCluster((code, json.dumps(live), "")), self.choices, self.root)

    def test_a_release_equal_to_the_saved_values_carries_nothing(self) -> None:
        self.assertEqual([], self.options(self.saved))

    def test_added_leaves_are_carried_and_the_listener_even_where_it_differs(self) -> None:
        live = json.loads(json.dumps(self.saved))
        live["listener"] = {"enabled": True, "port": 8766}
        live["docs"] = {"extraSource": {"enabled": True, "existingClaim": "example-docs"}}
        self.assertEqual([(("docs", "extraSource", "enabled"), True), (("docs", "extraSource", "existingClaim"), "example-docs"), (("listener", "enabled"), True), (("listener", "port"), 8766)], self.options(live))

    def test_a_changed_node_port_is_a_conflict_naming_the_key(self) -> None:
        live = json.loads(json.dumps(self.saved))
        live["workerListener"]["service"]["nodePort"] = 31000
        with self.assertRaises(WizardError) as caught:
            self.options(live)
        self.assertIn("workerListener.service.nodePort (release: 31000; this setup: 30943)", str(caught.exception))
        self.assertIn("--reuse-values", str(caught.exception))

    def test_a_saved_leaf_missing_from_the_release_is_a_conflict(self) -> None:
        live = json.loads(json.dumps(self.saved))
        del live["workerListener"]["names"]
        with self.assertRaises(WizardError) as caught:
            self.options(live)
        self.assertIn("workerListener.names (release: not set; this setup:", str(caught.exception))

    def test_the_migration_subtree_is_ignored(self) -> None:
        live = json.loads(json.dumps(self.saved))
        live["migration"] = {"planDigest": "d" * 64}
        self.assertEqual([], self.options(live))

    def test_an_unreadable_answer_refuses_rather_than_carrying_nothing(self) -> None:
        for answer in ((1, "", "Error: unreachable"), (0, "not json", ""), (0, "[1]", ""), (0, "null", "")):
            with self.subTest(answer=answer), self.assertRaises(WizardError) as caught:
                sk.hand_set_options(StubCluster(answer), self.choices, self.root)
            self.assertIn("Nothing was changed", str(caught.exception))

    def test_a_missing_or_unreadable_saved_file_refuses(self) -> None:
        (self.root / "values.yaml").write_text("{not json")
        with self.assertRaises(WizardError):
            self.options(self.saved)
        (self.root / "values.yaml").unlink()
        with self.assertRaises(WizardError):
            self.options(self.saved)

    def test_the_carried_file_is_private_and_the_saved_file_is_untouched(self) -> None:
        before = (self.root / "values.yaml").read_text()
        arguments = sk.carried_arguments(self.root, [(("backup", "schedule"), "17 3 * * *")])
        self.assertEqual(["-f", str(self.root / "values.carried.yaml")], arguments)
        self.assertEqual(0o600, stat.S_IMODE((self.root / "values.carried.yaml").stat().st_mode))
        self.assertEqual({"backup": {"schedule": "17 3 * * *"}}, json.loads((self.root / "values.carried.yaml").read_text()))
        self.assertEqual(before, (self.root / "values.yaml").read_text())
        self.assertEqual([], sk.carried_arguments(self.root, []))


if __name__ == "__main__":
    unittest.main()
