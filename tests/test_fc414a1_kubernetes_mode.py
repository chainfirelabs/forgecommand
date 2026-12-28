"""FC-41.4a1: Kubernetes mode in the controller pod (contract D3 and D7 as amended by r1-S1, S2, S6).

Fakes only, the same scratch world as the container-mode tests: a fake ``forgecommand`` on a scratch PATH and tripwires on every service manager.  No test runs ``kubectl``,
Helm, Docker, a cluster, a live controller, a network or a port.  The mode is ``FORGECOMMAND_KUBERNETES=1`` in the wizard's own environment and nothing else.
"""
from __future__ import annotations

import io
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import doctor_prerequisites as dp
from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from forgecommand import workstation_setup as ws
from tests import test_fc413a1_container_mode as a1

FORBIDDEN = ("kubectl", "helm", "docker", "compose", "systemctl", "sudo", "setup apply", "journalctl")
HOST_LINE = "on your machine run `forgecommand setup kubernetes --resume`"
COMPOSE = a1.COMPOSE


def lacks_forbidden(test: unittest.TestCase, text: str) -> None:
    lowered = text.lower()
    for word in FORBIDDEN:
        test.assertNotIn(word, lowered)


class ModeTests(unittest.TestCase):
    def test_only_exactly_one_counts(self) -> None:
        for value, expected in (("1", True), ("", False), ("0", False), ("true", False), ("yes", False), (" 1", False), ("11", False)):
            with self.subTest(value=value):
                self.assertEqual(ws.kubernetes_mode({"FORGECOMMAND_KUBERNETES": value}), expected)
        self.assertFalse(ws.kubernetes_mode({}))
        self.assertFalse(ws.kubernetes_mode({"FORGECOMMAND_CONTAINER": "1"}))
        with mock.patch.dict(os.environ, {"FORGECOMMAND_KUBERNETES": "1"}):
            self.assertTrue(ws.kubernetes_mode())

    def test_the_host_resume_line(self) -> None:
        pod = {"FORGECOMMAND_CONTAINER": "1", "FORGECOMMAND_KUBERNETES": "1", "FORGECOMMAND_COMPOSE_PROJECT": "other", "FORGECOMMAND_WORKER_LISTEN": "0.0.0.0:9443"}
        self.assertEqual(ws.host_resume_command(pod), HOST_LINE)
        lacks_forbidden(self, ws.host_resume_command(pod))

    def test_unset_is_container_mode_exactly_as_before(self) -> None:
        for env in ({"FORGECOMMAND_CONTAINER": "1"}, {"FORGECOMMAND_CONTAINER": "1", "FORGECOMMAND_KUBERNETES": "true"}, {"FORGECOMMAND_CONTAINER": "1", "FORGECOMMAND_KUBERNETES": ""}):
            with self.subTest(env=env):
                self.assertEqual(ws.host_resume_command(env), f"{COMPOSE} exec forgecommand forgecommand setup wizard --resume")
        self.assertEqual(ws.host_compose_command({}), COMPOSE)


class ResumeRecordTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "state"

    def write(self, **extra: object) -> None:
        sw.write_record(self.root, sw.ResumeRecord(reached_step="service", digests={}))
        path = self.root / sw.RECORD_NAME
        body = json.loads(path.read_text())
        body.update(extra)
        path.write_text(json.dumps(body))
        os.chmod(path, 0o600)
        note = self.root / (sw.RECORD_NAME + sw.DIGEST_NOTE_SUFFIX)
        note.unlink(missing_ok=True)

    def test_each_allowlisted_action_round_trips(self) -> None:
        for action in sw.HOST_ACTIONS:
            with self.subTest(action=action):
                sw.write_record(self.root, sw.ResumeRecord(reached_step="service", digests={}, pending_host_action=action))
                self.assertEqual(json.loads((self.root / sw.RECORD_NAME).read_text())["pending_host_action"], action)
                self.assertEqual(sw.read_record(self.root).pending_host_action, action)
        self.assertEqual(sw.HOST_ACTIONS, ("restart", "import-repository", "reconfigure", "agent-program"))

    def test_no_action_leaves_the_record_as_before(self) -> None:
        sw.write_record(self.root, sw.ResumeRecord(reached_step="service", digests={}))
        self.assertNotIn("pending_host_action", json.loads((self.root / sw.RECORD_NAME).read_text()))
        self.assertEqual(sw.read_record(self.root).pending_host_action, "")

    def test_a_bad_action_is_refused_in_plain_words(self) -> None:
        for bad in ("kubectl delete pod x", "Restart", "restart ", "rollout", 5, None, ["restart"], {"a": 1}):
            with self.subTest(bad=bad):
                self.write(pending_host_action=bad)
                with self.assertRaises(sw.WizardError) as raised:
                    sw.read_record(self.root)
                self.assertIn("host action this wizard does not know", str(raised.exception))
                self.assertIn("(without --resume)", str(raised.exception))

    def test_an_unknown_key_is_still_refused(self) -> None:
        self.write(host_action="restart")
        with self.assertRaises(sw.WizardError):
            sw.read_record(self.root)

    def test_the_context_refuses_an_unlisted_action_and_records_nothing(self) -> None:
        session = sw.Session(steps=(), look=sw.Look(styled=False), out=io.StringIO(), err=io.StringIO(), state_root=self.root, runner=sw.CommandRunner({}), answers=None, interactive=False)
        context = sw.StepContext(session, sw.Step(name="probe", title="p", phase="x", check=lambda _c: sw.FactResult(True, ""), act=lambda _c: None))
        with self.assertRaises(sw.WizardError):
            context.request_host_action("kubectl rollout restart")
        self.assertEqual(session.pending_host_action, "")
        context.request_host_action("restart")
        self.assertEqual(session.pending_host_action, "restart")


class PendingActionCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "state"

    def run_command(self) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        code = sw.pending_host_action(state_root=str(self.root), out=out, err=err, env={})
        return code, out.getvalue(), err.getvalue()

    def test_names_the_pending_action_as_json_and_writes_nothing(self) -> None:
        sw.write_record(self.root, sw.ResumeRecord(reached_step="service", digests={}, pending_host_action="import-repository"))
        before = sorted((p.name, p.read_bytes()) for p in self.root.iterdir())
        code, out, err = self.run_command()
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out), {"pending_host_action": "import-repository"})
        self.assertEqual(sorted((p.name, p.read_bytes()) for p in self.root.iterdir()), before)

    def test_none_when_the_record_names_none_or_does_not_exist(self) -> None:
        self.assertEqual(self.run_command()[:2], (0, '{"pending_host_action": null}\n'))
        sw.write_record(self.root, sw.ResumeRecord(reached_step="service", digests={}))
        self.assertEqual(self.run_command()[:2], (0, '{"pending_host_action": null}\n'))

    def test_a_bad_record_is_an_error_not_a_guess(self) -> None:
        sw.write_record(self.root, sw.ResumeRecord(reached_step="service", digests={}))
        path = self.root / sw.RECORD_NAME
        body = json.loads(path.read_text())
        body["pending_host_action"] = "kubectl delete"
        path.write_text(json.dumps(body))
        os.chmod(path, 0o600)
        code, out, err = self.run_command()
        self.assertEqual((code, out), (1, ""))
        self.assertIn("does not know", err)

    def test_it_is_a_flag_of_setup_wizard_and_runs_no_step(self) -> None:
        from forgecommand import cli
        parser_source = Path(cli.__file__).read_text()
        self.assertIn('"--pending-host-action"', parser_source)
        with mock.patch.object(sw, "run_from_arguments", side_effect=AssertionError("a wizard run started")), mock.patch.object(sw, "pending_host_action", return_value=0) as reader:
            self.assertEqual(cli.main(["setup", "wizard", "--pending-host-action", "--state-root", str(self.root)]), 0)
        reader.assert_called_once()


class Pod(a1.Guarded):
    """Container mode (the image's own signal) with the Kubernetes signal added, as the chart's pod has both."""

    def pod_env(self, **more: str) -> dict[str, str]:
        return self.container_env(FORGECOMMAND_KUBERNETES="1", FORGECOMMAND_KUBERNETES_RELEASE="example", FORGECOMMAND_KUBERNETES_NAMESPACE="example-ns", **more)

    def recorded(self) -> dict[str, object]:
        return json.loads((self.state_root / "wizard.json").read_text())

    def assert_pod_hand_off(self, text: str, action: str) -> None:
        lacks_forbidden(self, text)
        self.assertIn("Needs you:", text)
        self.assertIn(HOST_LINE, text)
        self.assertEqual(self.recorded()["pending_host_action"], action)        # exactly one named action, a string from the allowlist, never a command


class PodRestartTests(Pod):
    def restart_step(self, ran: list[str]) -> sw.Step:
        def act(context: sw.StepContext) -> None:
            steps_module._offer_restart(context, "10.0.0.20:8770", (self.never, lambda _h, _p: True))
            ran.append("returned")
        return sw.Step(name="restart-probe", title="A restart probe", phase="install and configure", check=lambda _c: sw.FactResult(False, "Not yet."), act=act)

    def test_the_restart_records_one_action_and_prints_no_command(self) -> None:
        ran: list[str] = []
        code, text = self.run_steps((self.restart_step(ran),), answers=self.answers(), env=self.pod_env())
        self.assertEqual((code, ran), (1, []), text)
        self.assert_pod_hand_off(text, "restart")
        self.assertIn("pod's main process", text)
        self.assertNotIn("container", text.lower().replace("the container's", ""))

    def test_after_the_restart_the_person_says_so_and_the_wizard_goes_on(self) -> None:
        ran: list[str] = []
        code, text = self.run_steps((self.restart_step(ran),), answers=self.answers(**{"restart-probe": {"controller_restarted": True}}), env=self.pod_env())
        self.assertEqual(ran, ["returned"], text)
        self.assertNotIn("pending_host_action", self.recorded())

    def test_unset_is_the_container_text_byte_for_byte(self) -> None:
        ran: list[str] = []
        code, text = self.run_steps((self.restart_step(ran),), answers=self.answers(), env=self.container_env())
        self.assertIn(f"{COMPOSE} restart forgecommand", text)
        self.assertIn(f"{COMPOSE} exec forgecommand forgecommand setup wizard --resume", text)
        self.assertNotIn("pending_host_action", self.recorded())
        self.assertNotIn("kubernetes", text)


class PodListenerTests(Pod):
    def probe(self) -> sw.Step:
        return sw.Step(name="listener-probe", title="A probe", phase="install and configure", check=lambda _c: sw.FactResult(False, "Not yet."),
                       act=lambda c: steps_module._turn_on_listener(c, {"url": "http://10.0.0.20:8000"}))

    def test_the_listener_records_reconfigure_and_prints_no_command(self) -> None:
        code, text = self.run_steps((self.probe(),), answers=self.answers(), env=self.pod_env())
        self.assertEqual(code, 1, text)
        self.assert_pod_hand_off(text, "reconfigure")
        self.assertNotIn("WORKER_PUBLISH_ADDRESS", text)
        self.assertEqual(self.calls(), [])

    def test_unset_is_the_container_hand_off_exactly(self) -> None:
        code, text = self.run_steps((self.probe(),), answers=self.answers(), env=self.container_env())
        self.assertIn("settings.sh plan --overlay worker-listener --worker-address <", text)
        self.assertIn("settings.sh apply --confirm <digest from the plan> --overlay worker-listener", text)
        self.assertIn(f"{COMPOSE} up -d", text)
        self.assertNotIn("export FORGECOMMAND_", text)
        self.assertNotIn("pending_host_action", self.recorded())


class PodRepositoryTests(Pod):
    def test_a_running_controller_records_import_repository_and_prints_no_command(self) -> None:
        self.seed()
        (self.fake / "controller-running").write_text("")
        answers = self.answers(repository=self.repo_inputs())
        code, text = self.run_steps(self.container_install()[1:2], answers=answers, env=self.pod_env())
        self.assertEqual(code, 1, text)
        self.assert_pod_hand_off(text, "import-repository")
        self.assertNotIn("DIGEST", text)
        self.assertNotIn("repo add", text)
        self.assertEqual(self.recorded()["reached_step"], "repository")
        self.assertFalse((self.vconfig / "repositories.json").exists())


    def test_with_no_answers_and_no_controller_it_hands_off_directly_without_asking_or_planning(self) -> None:
        self.seed()
        code, text = self.run_steps(self.container_install()[1:2], answers=self.answers(), env=self.pod_env())
        self.assertEqual(code, 1, text)
        self.assert_pod_hand_off(text, "import-repository")
        self.assertIn("brought in from your machine", text)
        self.assertNotIn("repo add", text)
        self.assertNotIn("Full path of the Git checkout", text)
        self.assertNotIn("DIGEST", text)
        self.assertEqual([call for call in self.calls() if call[:2] == ["repo", "add"]], [])
        self.assertEqual(self.recorded()["reached_step"], "repository")
        self.assertFalse((self.vconfig / "repositories.json").exists())


class PodServiceTests(Pod):
    def test_not_answering_prints_no_command_and_starts_nothing(self) -> None:
        self.seed()
        code, text = self.run_steps(self.container_install()[-1:], answers=self.answers(), env=self.pod_env())
        self.assertEqual(code, 1, text)
        lacks_forbidden(self, text)
        self.assertIn(HOST_LINE, text)
        self.assertIn("pod's main process", text)
        self.assertIn("choose retry", text)


class PodHintTests(unittest.TestCase):
    def hint(self, env: dict[str, str]) -> str:
        from tests.test_fc413d8_worker_listener import Fake
        context = Fake(env)
        with self.assertRaises(StopIteration):
            steps_module._server_target(context, lambda _host: [])         # type: ignore[arg-type]
        return "\n".join(context.said)

    def test_the_pod_hint_has_no_other_tool_text(self) -> None:
        text = self.hint({"FORGECOMMAND_CONTAINER": "1", "FORGECOMMAND_KUBERNETES": "1"})
        lacks_forbidden(self, text)
        self.assertIn("127.0.0.1 is the pod itself", text)

    def test_unset_is_the_container_hint(self) -> None:
        self.assertIn("host.docker.internal", self.hint({"FORGECOMMAND_CONTAINER": "1"}))
        self.assertEqual(self.hint({}), f"{steps_module._SERVER_HINT}\n(type back to start this step again)")


class PodSandboxTests(Pod):
    """D7 (r1-S1): the pod verifies the check-execution mode it was given and reports a mismatch as host action ``reconfigure``."""

    def found(self, path: str, **fallback: object) -> dict[str, object]:
        return {"path": path, "available": path != "unavailable", "sandbox": "bubblewrap cannot create its sandbox here", "job_fallback": {"configured": False, "ready": None, "detail": "not configured", **fallback}}

    def diagnostic(self, found: dict[str, object], env: dict[str, str]) -> dp.Diagnostic:
        with mock.patch("forgecommand.verification.describe_check_path", return_value=found):
            return dp._sandbox(env)

    def test_the_pod_profile_working_is_healthy(self) -> None:
        item = self.diagnostic(self.found("in-process-sandbox"), {"FORGECOMMAND_KUBERNETES": "1"})
        self.assertEqual(item.status, "HEALTHY")
        self.assertIn("in the pod itself", item.reason)

    def test_the_job_fallback_working_is_healthy(self) -> None:
        item = self.diagnostic(self.found("job-fallback", configured=True, ready=True), {"FORGECOMMAND_KUBERNETES": "1"})
        self.assertEqual(item.status, "HEALTHY")
        self.assertIn("separate short-lived Jobs", item.reason)

    def test_neither_is_blocked_with_a_host_side_fix_and_no_command(self) -> None:
        for fallback in ({}, {"configured": True, "ready": False, "detail": "the service account is not allowed to: create jobs"}):
            with self.subTest(fallback=fallback):
                item = self.diagnostic(self.found("unavailable", **fallback), {"FORGECOMMAND_CONTAINER": "1", "FORGECOMMAND_KUBERNETES": "1"})
                self.assertEqual(item.status, "BLOCKED")
                lacks_forbidden(self, item.reason + " " + str(item.remediation))
                self.assertIn(HOST_LINE, str(item.remediation))

    def test_unset_keeps_the_container_and_ordinary_checks(self) -> None:
        with mock.patch("forgecommand.verification.probe_check_sandbox", return_value=(False, "bubblewrap is not installed at /usr/bin/bwrap")), \
                mock.patch("forgecommand.verification.describe_check_path", side_effect=AssertionError("the Kubernetes check was used")):
            container = dp._sandbox({"FORGECOMMAND_CONTAINER": "1"})
            ordinary = dp._sandbox({})
        self.assertIn(COMPOSE, str(container.remediation))
        self.assertIn("Install bubblewrap", str(ordinary.remediation))

    def test_the_agent_program_fix_in_the_pod_has_no_other_tool_text(self) -> None:
        item = dp._agent_program("/nonexistent/agent-tool", "/nonexistent", None, {"FORGECOMMAND_CONTAINER": "1", "FORGECOMMAND_KUBERNETES": "1"})
        lacks_forbidden(self, str(item.remediation))
        text = str(item.remediation)
        self.assertIn("forgecommand setup kubernetes --resume", text)
        self.assertIn("agent-program step", text)
        self.assertIn("built FROM the ForgeCommand image", text)
        self.assertNotIn("cannot add one to itself", text)
        self.assertTrue(text.rstrip().endswith("again."))
        self.assertIn("forgecommand doctor --prerequisites --agent-program /nonexistent/agent-tool", text)

    def test_a_blocked_sandbox_step_records_reconfigure(self) -> None:
        payload = {"checks": [{"check_id": "prerequisites.sandbox", "status": "BLOCKED", "reason": "x", "remediation": "y"}]}
        step = steps_module._step("sandbox", "The check sandbox works", "prerequisites.sandbox")
        # the fake `forgecommand doctor --prerequisites` answers through the command seam
        outcome = mock.Mock(code=1, withheld=False, data=payload, stdout="", stderr="")
        with mock.patch.object(sw.StepContext, "read_json", return_value=outcome):
            code, text = self.run_steps((step,), answers=self.answers(), env=self.pod_env())
        self.assertEqual(code, 1, text)
        self.assert_pod_hand_off(text, "reconfigure")
        self.assertIn("Checks cannot run in this pod", text)


class ChartTests(unittest.TestCase):
    ROOT = Path(__file__).resolve().parents[1]

    def test_the_statefulset_sets_the_signal_and_the_names_and_no_secret(self) -> None:
        text = (self.ROOT / "deploy" / "helm" / "forgecommand" / "templates" / "statefulset.yaml").read_text()
        self.assertIn('name: FORGECOMMAND_KUBERNETES\n              value: "1"', text)
        for name in ("RELEASE", "NAMESPACE", "STATEFULSET", "POD"):
            self.assertIn(f"FORGECOMMAND_KUBERNETES_{name}", text)
        self.assertIn("fieldPath: metadata.name", text)
        # Once for the init container that seeds the configuration (row 6b, AP1) and once for the controller container.
        self.assertEqual(re.findall(r"FORGECOMMAND_KUBERNETES\w*", text).count("FORGECOMMAND_KUBERNETES"), 2)


if __name__ == "__main__":
    unittest.main()
