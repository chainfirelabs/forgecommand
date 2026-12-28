"""Audit P4-09: the guided Kubernetes setup never cuts off running work when it upgrades, reconfigures or repairs the release.

After the pause and drain it asks the pod's own ``status`` how many workers run work; running or unknown refuses before anything is stopped or upgraded.
Fakes only (the fake kubectl and helm of the FC-41.4a3a module); nothing reaches a cluster, a registry or a port.
"""
from __future__ import annotations

import json
from pathlib import Path

from forgecommand import setup_kubernetes as sk
from tests import test_fc414a3a_setup_kubernetes as k

RECONFIGURE = {"cluster-host-action": {"model_placement": "elsewhere", "worker_names": "10.0.0.20", "check_sandbox": "job"}}


def words(case: k.Case) -> list[str]:
    """One word per call that matters, in order."""
    found: list[str] = []
    for entry in case.log():
        program, rest = entry[0], entry[1:]
        if "--context" in rest:
            rest = rest[rest.index("--context") + 2:]
        if program == "helm" and "upgrade" in rest[:6]:
            found.append("helm")
        elif program == "kubectl" and rest[:1] == ["scale"]:
            found.append("scale-" + rest[-1].split("=")[1])
        elif program == "kubectl" and rest[:1] == ["exec"]:
            tail = tuple(rest[-2:])
            found.extend({("--json", "status"): ["status"], ("workers", "drain"): ["drain"], ("workers", "resume"): ["workers-resume"]}.get(tail, [rest[-1]] if rest[-1] in ("pause", "resume") else []))
    return found


class ImageUpgrade(k.UpgradeBase):
    def test_running_work_refuses_before_scale_down_or_helm(self) -> None:
        self.put("status_out", json.dumps({"active_worker_count": 2}))
        code, out, err = self.rerun()
        self.assertEqual(1, code)
        text = out + err
        self.assertIn("2 workers are still running work", text)
        self.assertIn("nothing was stopped or upgraded", text)
        self.assertIn("stays paused and drained", text)
        self.assertIn(f"`{sk.RESUME_COMMAND}`", text)
        self.assertIn("workers resume", text)       # the way to let work start again if they give up
        self.assertEqual(["pause", "drain", "status"], words(self))
        self.assertEqual(self.before, (self.state / "values.yaml").read_text())

    def test_one_worker_is_said_in_the_singular(self) -> None:
        self.put("status_out", json.dumps({"active_worker_count": 1}))
        _code, out, err = self.rerun()
        self.assertIn("1 worker is still running work", out + err)

    def test_an_unknown_count_refuses_and_is_never_none(self) -> None:
        for name, rc, body in (("failed", "1", ""), ("not json", "0", "nope"), ("no count", "0", "{}"), ("negative", "0", '{"active_worker_count": -1}'),
                               ("text", "0", '{"active_worker_count": "0"}'), ("bool", "0", '{"active_worker_count": false}'), ("list", "0", "[]")):
            with self.subTest(name):
                (self.fake / "argv.log").unlink(missing_ok=True)
                self.put("status_rc", rc)
                self.put("status_out", body)
                code, out, err = self.rerun()
                self.assertEqual(1, code)
                self.assertIn("could not be learned whether any work is still running", out + err)
                self.assertEqual(["pause", "drain", "status"], words(self))

    def test_no_running_work_proceeds_after_the_check(self) -> None:
        code, out, err = self.rerun()
        self.assertEqual(1, code, out + err)       # the run ends at the missing pod to attach to, as in the other upgrade tests
        self.assertEqual(["pause", "drain", "status", "scale-0"], words(self)[:4])
        self.assertEqual(1, len(self.upgrades()))

    def test_the_status_command_is_shown_before_the_yes(self) -> None:
        _code, out, _err = self.rerun()
        self.assertIn(f"forgecommand --root {sk.STATE_ROOT_IN_POD} --json status", out)

    def test_an_unreachable_pod_carries_on_and_says_so(self) -> None:
        self.put("pause_fail", "1")
        self.put("drain_old_only", "1")
        code, out, _err = self.rerun()
        self.assertNotIn("status", words(self))
        self.assertIn("scale-0", words(self))
        self.assertIn("the check for running workers is skipped", out)
        self.assertEqual(1, len(self.upgrades()), (code, out))


    def test_a_running_pod_that_will_not_pause_refuses_before_scale_down(self) -> None:
        self.put("pause_fail", "1")
        self.put("drain_old_only", "1")
        self.put("pod_json", json.dumps({"metadata": {"name": "forgecommand-0"}, "status": {"phase": "Running"}}))
        _code, out, err = self.rerun()
        self.assertNotIn("scale-0", words(self))
        self.assertEqual(0, len(self.upgrades()))
        self.assertIn("would not pause", out + err)

class ForceQuiesce(k.UpgradeBase):
    """POSTM2-P4-09B: the chart's init step refuses a schema change on a controller that was not paused; the setup forces it only when no controller answered to be paused."""

    def test_no_answer_and_a_pending_migration_sets_the_force_for_this_one_upgrade_and_says_so(self) -> None:
        self.put("pause_fail", "1")
        self.put("drain_old_only", "1")
        self.put("plan_out", json.dumps(k.UpgradeTests.PENDING))
        code, out, err = self.rerun()
        (call,) = self.upgrades()
        self.assertEqual({"planDigest": "d" * 64, "forceQuiesce": True}, json.loads((self.fake / "values_seen.json").read_text())["migration"], (code, out, err))
        self.assertIn("No controller was running to pause", out)
        self.assertIn("migration.forceQuiesce: true", out)
        self.assertIn("verified backup", out)
        self.assertLess(out.index("migration.forceQuiesce: true"), out.index("These are the settings for the upgrade"))
        for name in ("values.yaml",):
            self.assertNotIn("migration", (self.state / name).read_text())
            self.assertNotIn("forceQuiesce", (self.state / name).read_text())
        self.assertNotIn("values.carried.yaml", " ".join(call))

    def test_no_answer_without_a_pending_migration_forces_nothing(self) -> None:
        self.put("pause_fail", "1")
        self.put("drain_old_only", "1")
        self.rerun()                                  # the default plan is UP_TO_DATE
        self.assertEqual(1, len(self.upgrades()))
        self.assertNotIn("migration", json.loads((self.fake / "values_seen.json").read_text()))

    def test_a_paused_controller_never_forces(self) -> None:
        self.put("plan_out", json.dumps(k.UpgradeTests.PENDING))
        _code, out, _err = self.rerun()
        self.assertEqual(["pause", "drain", "status", "scale-0"], words(self)[:4])
        self.assertEqual({"planDigest": "d" * 64}, json.loads((self.fake / "values_seen.json").read_text())["migration"])
        self.assertNotIn("forceQuiesce", out)

    def test_a_pause_without_the_drain_refuses_before_anything_is_stopped(self) -> None:
        """One switch set and not the other: the chart's init step would refuse the schema change after the stop, so the setup refuses first and stops nothing."""
        self.put("drain_fail", "1")
        self.put("plan_out", json.dumps(k.UpgradeTests.PENDING))
        code, out, err = self.rerun()
        self.assertEqual(1, code)
        self.assertEqual(["pause", "drain"], words(self))          # both tried; no status, no stop
        self.assertEqual(0, len(self.upgrades()))
        self.assertIn("could not be both paused and drained", out + err)
        self.assertIn("nothing was stopped or upgraded", out + err)
        self.assertIn("workers resume", out + err)
        self.assertEqual(self.before, (self.state / "values.yaml").read_text())

    def test_a_persons_own_migration_values_are_never_carried_over_the_setups(self) -> None:
        """``helm get values`` is read without its migration subtree, so a hand-set forceQuiesce is neither carried nor a conflict: each upgrade starts from the chart default."""
        self.put("plan_out", json.dumps(k.UpgradeTests.PENDING))
        self.put("hand_values.json", json.dumps({"migration": {"forceQuiesce": True, "planDigest": "e" * 64}}))
        code, out, err = self.rerun()
        self.assertEqual({"planDigest": "d" * 64}, json.loads((self.fake / "values_seen.json").read_text())["migration"], (code, out, err))
        (call,) = self.upgrades()
        self.assertNotIn("values.carried.yaml", " ".join(call))


class Change(k.Case):
    """Reconfigure and repair of a deployed or failed release of this setup."""

    CONFIRM = ("cluster-context", "cluster-namespace", "cluster-release", "cluster-host-action")

    def setUp(self) -> None:
        super().setUp()
        self.kube = str(Path(self.tmp.name) / "kube")
        self.run_setup(self.answers(confirm=("cluster-context", "cluster-namespace")))
        self.put("sts_stamp", json.loads((self.state / "release-stamp.json").read_text())["stamp"])
        self.put("release", "deployed")
        (self.fake / "argv.log").unlink()
        self.put("pod_rc", "1")

    def go(self, pending: str | None = None, *, inputs: dict | None = None):  # type: ignore[no-untyped-def]
        if pending is not None:
            self.put("pending", pending)
        return self.run_setup(self.answers(confirm=self.CONFIRM, inputs=inputs), attach=lambda argv, env: 0, kubeconfig=self.kube)

    def reconfigure(self):  # type: ignore[no-untyped-def]
        return self.go('{"pending_host_action": "reconfigure"}', inputs=RECONFIGURE)

    def running_pod(self, phase: str = "Running") -> None:
        self.put("pod_json", json.dumps({"metadata": {"name": "forgecommand-0"}, "status": {"phase": phase}}))

    def test_reconfigure_pauses_drains_checks_then_upgrades_then_resumes(self) -> None:
        code, out, err = self.reconfigure()
        self.assertEqual(["pause", "drain", "status", "helm", "resume", "workers-resume"], words(self), (code, out, err))
        self.assertIn("Work is allowed again.", out)
        self.assertIn("--json status", out)

    def test_reconfigure_with_running_work_refuses_before_helm_and_before_the_values_are_saved(self) -> None:
        before = (self.state / "values.yaml").read_text()
        self.put("status_out", json.dumps({"active_worker_count": 4}))
        code, out, err = self.reconfigure()
        self.assertEqual(1, code)
        self.assertIn("4 workers are still running work", out + err)
        self.assertEqual(["pause", "drain", "status"], words(self))
        self.assertEqual(before, (self.state / "values.yaml").read_text())

    def test_reconfigure_with_an_unknown_count_refuses(self) -> None:
        self.put("status_out", "garbage")
        code, out, err = self.reconfigure()
        self.assertEqual(1, code)
        self.assertIn("could not be learned whether any work is still running", out + err)
        self.assertNotIn("helm", words(self))

    def test_reconfigure_with_an_unreachable_pod_goes_on_and_says_so(self) -> None:
        self.put("pause_fail", "1")
        self.put("drain_old_only", "1")
        _code, out, _err = self.reconfigure()
        self.assertEqual(["pause", "drain", "helm"], words(self))
        self.assertIn("the check for running workers is skipped", out)

    def test_reconfigure_with_a_running_pod_that_will_not_pause_refuses_before_helm(self) -> None:
        self.put("pause_fail", "1")
        self.put("drain_old_only", "1")
        self.running_pod()
        _code, out, err = self.reconfigure()
        self.assertNotIn("helm", words(self))
        self.assertIn("would not pause", out + err)

    def test_a_failed_reconfigure_says_the_controller_stays_paused(self) -> None:
        self.put("helm_fail", "1")
        code, out, err = self.reconfigure()
        self.assertEqual(1, code)
        self.assertIn("stays so until you allow work again", out + err)
        self.assertNotIn("resume", words(self))

    def test_repair_with_a_running_pod_checks_first(self) -> None:
        self.put("release", "failed")
        self.running_pod()
        code, out, err = self.go()
        self.assertEqual(["pause", "drain", "status", "helm", "resume", "workers-resume"], words(self), (code, out, err))
        self.assertIn("--json status", out)

    def test_repair_with_running_work_refuses_before_helm(self) -> None:
        self.put("release", "failed")
        self.running_pod()
        self.put("status_out", json.dumps({"active_worker_count": 2}))
        code, out, err = self.go()
        self.assertEqual(1, code)
        self.assertIn("2 workers are still running work", out + err)
        self.assertEqual(["pause", "drain", "status"], words(self))

    def skipped(self, phase: str | None) -> None:
        self.put("release", "failed")
        if phase:
            self.running_pod(phase)
        code, out, err = self.go()
        self.assertEqual(["helm"], words(self), (code, out, err))
        self.assertIn("the check for running workers is skipped", out)

    def test_repair_without_a_pod_proceeds_and_says_the_check_was_skipped(self) -> None:
        self.skipped(None)

    def test_repair_with_a_pod_that_is_not_running_proceeds_and_says_the_check_was_skipped(self) -> None:
        self.skipped("Pending")
