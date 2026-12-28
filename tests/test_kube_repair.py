"""Stage 18b repair cycle: the regressions of the review's findings, each failing before its fix.

Pure pieces first (the pod's specification judged, the tripwire's errors, the pod's patience and its SIGTERM, the process containment and the hardening), then the end-to-end ones with a
fake Kubernetes API and the real pod code (a thief who has read a pending pod's specification, a pod ended by its cluster, a sidecar a webhook added, a silent pod that holds capacity,
the checks a test job's pod gets, a pending pod-only step).
"""
from __future__ import annotations

import copy
import errno
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

from forgecommand import check_job_runner, kube_pod_spec as spec
from forgecommand.errors import ConductorError
from forgecommand.kube_adapter import cluster_view_for_attempt, pod_spec_problem
from forgecommand.kube_config import EXAMPLE, image_digest_of, parse_config
from forgecommand.kube_watch import pod_facts
from forgecommand.pod_tokens import DEADLINE_MARGIN_SECONDS, PodTokens
from forgecommand.runtime import pod_only
from forgecommand.errors import ConfigurationError
from forgecommand.inference_policy import TRUST_DIRECTORY, InferenceTargetRefused, tls_context
from forgecommand.worker.config import WorkerConfig
from forgecommand.worker.pod import EXIT_REFUSED, PodSeams, _Termination, install_signals, run_pod
from tests.kube_world import CLUSTER, KubeWorld, setUpModule  # noqa: F401
from tests.test_kube_config import make_certificate

NEEDS = shutil.which("openssl") and shutil.which("git") and os.path.exists("/usr/bin/bwrap")
BASE = copy.deepcopy(EXAMPLE) | {"image": "registry.example.test/forgecommand-worker@sha256:" + "b" * 64}
FINGERPRINT = "f" * 64
SRC = str(Path(__file__).resolve().parents[1] / "src")


def expected_pod_spec(**changes) -> dict:
    return spec.build_job(parse_config(BASE | changes), "example-cluster", "job-1", token="t", fingerprint=FINGERPRINT)["spec"]["template"]["spec"]


class PodSpecJudgementTests(unittest.TestCase):
    """The pod the cluster made is compared with the pod the controller asked for, in what matters for trust."""

    def test_the_pod_the_controller_asked_for_is_the_same_and_what_the_cluster_adds_on_its_own_is_not_a_difference(self) -> None:
        wanted = expected_pod_spec()
        self.assertIsNone(pod_spec_problem(copy.deepcopy(wanted), wanted))
        observed = copy.deepcopy(wanted)
        observed.update({"tolerations": [{"key": "node.example.test/default", "operator": "Exists"}], "serviceAccountName": "default", "dnsPolicy": "ClusterFirst", "schedulerName": "default-scheduler",
                         "priority": 0, "nodeName": "example-node", "enableServiceLinks": False})
        observed["containers"][0]["env"].append({"name": "INJECTED", "value": "1"})
        observed["containers"][0]["securityContext"]["seccompProfile"] = dict(wanted["containers"][0]["securityContext"]["seccompProfile"])
        observed["volumes"].append({"name": "kube-api-access-x", "projected": {}})
        self.assertIsNone(pod_spec_problem(observed, wanted))

    def test_a_container_or_an_init_container_the_controller_did_not_ask_for_is_a_difference(self) -> None:
        wanted = expected_pod_spec()
        sidecar = copy.deepcopy(wanted)
        sidecar["containers"].append({"name": "mesh-proxy", "image": "registry.example.test/proxy:1"})
        self.assertIn("containers the controller did not ask for", pod_spec_problem(sidecar, wanted))
        init = copy.deepcopy(wanted)
        init["initContainers"] = [{"name": "setup", "image": "registry.example.test/setup:1"}]
        self.assertIn("extra container", pod_spec_problem(init, wanted))
        renamed = copy.deepcopy(wanted)
        renamed["containers"][0]["name"] = "other"
        self.assertIn("containers the controller did not ask for", pod_spec_problem(renamed, wanted))

    def test_another_image_command_or_security_setting_or_a_host_namespace_is_a_difference(self) -> None:
        wanted = expected_pod_spec()
        cases = {
            "image": lambda pod: pod["containers"][0].update(image="registry.example.test/forgecommand-worker@sha256:" + "c" * 64),
            "command": lambda pod: pod["containers"][0].update(command=["/bin/sh"]),
            "args": lambda pod: pod["containers"][0].update(args=["-c", "sleep 1"]),
            "privileged": lambda pod: pod["containers"][0]["securityContext"].update(privileged=True),
            "runAsUser": lambda pod: pod["containers"][0]["securityContext"].update(runAsUser=0),
            "readOnlyRootFilesystem": lambda pod: pod["containers"][0]["securityContext"].update(readOnlyRootFilesystem=False),
            "hostNetwork": lambda pod: pod.update(hostNetwork=True),
            "hostPID": lambda pod: pod.update(hostPID=True),
            "automountServiceAccountToken": lambda pod: pod.update(automountServiceAccountToken=True),
            "hostUsers": lambda pod: pod.update(hostUsers=True),
        }
        for name, change in cases.items():
            with self.subTest(name):
                observed = copy.deepcopy(wanted)
                change(observed)
                self.assertIn(name, pod_spec_problem(observed, wanted) or "")


class WatchedContainerTests(unittest.TestCase):
    def test_only_the_agent_container_speaks_for_the_image_and_the_exit(self) -> None:
        pod = {"metadata": {"name": "p", "uid": "u", "labels": {"forgecommand-role": "agent"}, "ownerReferences": [{"kind": "Job", "name": "fc-job-1", "uid": "ju"}]},
               "status": {"phase": "Running", "containerStatuses": [
                   {"name": "mesh-proxy", "imageID": "registry.example.test/proxy@sha256:" + "d" * 64, "restartCount": 7, "state": {"terminated": {"exitCode": 9, "reason": "Error"}}},
                   {"name": "agent", "imageID": "registry.example.test/forgecommand-worker@sha256:" + "b" * 64, "restartCount": 0, "state": {"running": {}}}]}}
        facts = pod_facts(pod)
        self.assertEqual("registry.example.test/forgecommand-worker@sha256:" + "b" * 64, facts["image_id"])
        self.assertEqual((None, 0), (facts["exit_code"], facts["restart_count"]), "a sidecar's exit and restarts are not the agent's")
        self.assertEqual("ju", facts["job_uid"])

    def test_an_image_id_is_the_digest_at_the_end_of_a_repository_reference_and_nothing_else(self) -> None:
        digest = "b" * 64
        self.assertEqual(digest, image_digest_of(f"registry.example.test/x@sha256:{digest}"))
        self.assertEqual(digest, image_digest_of(f"docker-pullable://registry.example.test/x@sha256:{digest}"))
        self.assertIsNone(image_digest_of(f"docker://sha256:{digest}"), "the id of an image's configuration is not the digest the configuration pins")
        self.assertIsNone(image_digest_of(f"registry.example.test/x@sha256:{digest}extra"))
        self.assertIsNone(image_digest_of(f"sha256:{digest}@registry"))


class TripwireErrorTests(unittest.TestCase):
    """S-W2: only errors that say 'could not get there' count as cut off; an error that says nothing about the network is not a pass."""

    def attempt(self, error: BaseException):
        with patch("socket.create_connection", side_effect=error):
            return check_job_runner._reachable("10.96.0.1", 443, 0.1)

    def test_errors_that_mean_unreachable_are_unreachable(self) -> None:
        for error in (ConnectionRefusedError(errno.ECONNREFUSED, "refused"), OSError(errno.EHOSTUNREACH, "no route"), OSError(errno.ENETUNREACH, "no network"), PermissionError(errno.EACCES, "denied"),
                      PermissionError(errno.EPERM, "not permitted"), socket.timeout("timed out"), TimeoutError("timed out")):
            with self.subTest(type(error).__name__ + str(getattr(error, "errno", ""))):
                self.assertIs(False, self.attempt(error))

    def test_errors_that_say_nothing_about_the_network_are_unknown_and_never_a_pass(self) -> None:
        for number in (errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM, errno.EADDRNOTAVAIL):
            with self.subTest(errno.errorcode[number]):
                self.assertIsNone(self.attempt(OSError(number, "pressure")))

    def test_the_tripwire_fails_when_an_address_could_not_be_judged(self) -> None:
        ok, why = check_job_runner.network_isolation([("10.96.0.1", 443), ("10.0.0.99", 443)], reachable=lambda host, port, timeout: None if host == "10.96.0.1" else False, wait=0.0)
        self.assertFalse(ok)
        self.assertIn("could not tell whether it can reach 10.96.0.1:443", why)
        self.assertEqual((True, ""), check_job_runner.network_isolation([("10.96.0.1", 443)], reachable=lambda *_: False, wait=0.0))
        ok, why = check_job_runner.network_isolation([("10.96.0.1", 443), ("10.0.0.99", 443)], reachable=lambda host, port, timeout: True if port == 443 and host.endswith(".99") else None, wait=0.0)
        self.assertIn("can still reach 10.0.0.99:443", why)


def pod_environ(root: Path, port: int, **changes: str) -> dict[str, str]:
    environ = {"FORGECOMMAND_POD_TOKEN": "t" * 43, "FORGECOMMAND_POD_CONTROLLER": f"127.0.0.1:{port}", "FORGECOMMAND_POD_SERVER_NAME": "worker.example.test",
               "FORGECOMMAND_POD_AUTHORITY_FINGERPRINT": FINGERPRINT, "FORGECOMMAND_POD_JOB": "job-1", "FORGECOMMAND_POD_ISOLATION": "sandbox", "FORGECOMMAND_POD_AGENT": "/opt/agent/bin/agent",
               "FORGECOMMAND_POD_ROOT": str(root), "FORGECOMMAND_POD_NAME": "fc-job-x-abcde", "FORGECOMMAND_POD_UID": "uid-1", "FORGECOMMAND_POD_START_SECONDS": "4"}
    environ.update(changes)
    return environ


def closed_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class PodInferenceTrustTests(unittest.TestCase):
    """SOL-MAX H-05 (K-T5, pod side): the pod stores the certificates the controller sent for its HTTPS model servers, checked, privately and without overwriting, before anything runs."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "pod"
        self.said: list[str] = []
        self.pem, self.digest, _ = make_certificate()

    def run_with(self, trust, **patches) -> int:
        """The real pod code against a scripted controller whose redeem reply carries ``trust``; returns the pod's exit code."""
        reply = MagicMock(status=200)
        reply.json.return_value = {"certificate_pem": "pem", "grant": {"job_id": "job-1"}, "endpoints": [], "required_isolation": "pod-only", "tripwire": {"canaries": []}, "inference_trust": trust}
        client = MagicMock()
        client.post_json.return_value = reply
        seams = PodSeams(say=self.said.append, reachable=lambda host, port, timeout: False, measure_isolation=lambda: {"user_namespace": False}, tripwire_wait=0.0,
                         nameservers=lambda: [], pause=lambda seconds: False)
        with patch("forgecommand.worker.pod.WorkerIdentity"), patch("forgecommand.worker.pod.fetch_authority", return_value={"authority_pem": ""}), \
                patch("forgecommand.worker.pod.ControllerClient", return_value=client), patch("forgecommand.worker.pod.WorkerRunner") as runner, \
                patch("forgecommand.worker.pod.pod_self_test") as self_test:
            code = run_pod(pod_environ(self.root, 1), seams=seams)
        self.runner, self.self_test, self.client = runner, self_test, client
        return code

    def trust_file(self, digest: str | None = None) -> Path:
        return self.root / TRUST_DIRECTORY / f"{digest or self.digest}.pem"

    def assert_ran_nothing(self) -> None:
        self.runner.assert_not_called()
        self.self_test.assert_not_called()
        self.client.post_json.assert_called_once()       # only the redeem: no report was made either
        self.assertTrue(any("Nothing was run" in line for line in self.said), self.said)

    def test_a_redeemed_certificate_is_stored_under_its_own_digest_in_a_private_folder_and_a_private_file(self) -> None:
        self.run_with([{"sha256": self.digest, "pem": self.pem}])
        self.assertEqual(0o700, self.root.stat().st_mode & 0o777)
        self.assertEqual(0o700, self.trust_file().parent.stat().st_mode & 0o777)
        self.assertEqual(0o600, self.trust_file().stat().st_mode & 0o777)
        self.assertEqual(self.pem.strip(), self.trust_file().read_text().strip())
        self.assertEqual([], [path.name for path in self.trust_file().parent.iterdir() if path.name.startswith(".")], "no temporary file is left behind")

    def test_a_digest_that_is_not_the_certificates_refuses_the_start_before_the_agent_runs_and_stores_nothing(self) -> None:
        wrong = "a" * 64
        code = self.run_with([{"sha256": wrong, "pem": self.pem}])
        self.assertEqual(EXIT_REFUSED, code)
        self.assert_ran_nothing()
        self.assertTrue(any("does not match the fingerprint" in line for line in self.said), self.said)
        self.assertFalse(self.trust_file(wrong).exists())
        self.assertFalse(self.trust_file().exists())

    def test_an_existing_different_file_is_never_overwritten_and_refuses_the_start(self) -> None:
        self.trust_file().parent.mkdir(parents=True, mode=0o700)
        self.trust_file().write_text("something else\n")
        code = self.run_with([{"sha256": self.digest, "pem": self.pem}])
        self.assertEqual(EXIT_REFUSED, code)
        self.assert_ran_nothing()
        self.assertEqual("something else\n", self.trust_file().read_text())
        self.assertTrue(any("did not overwrite" in line for line in self.said), self.said)

    def test_an_existing_file_with_the_same_certificate_is_fine(self) -> None:
        self.trust_file().parent.mkdir(parents=True, mode=0o700)
        self.trust_file().write_text(self.pem.strip() + "\n")
        self.run_with([{"sha256": self.digest, "pem": self.pem}])
        self.assertFalse(any("Nothing was run" in line and "trust" in line for line in self.said), self.said)
        self.assertEqual(self.pem.strip() + "\n", self.trust_file().read_text())

    def test_a_malformed_item_or_an_unreadable_certificate_refuses_the_start(self) -> None:
        for trust in ("not a list", [{"sha256": self.digest}], [{"sha256": self.digest, "pem": "not a certificate"}], [{"sha256": self.digest, "pem": self.pem + self.pem}]):
            with self.subTest(trust=trust):
                self.said.clear()
                self.assertEqual(EXIT_REFUSED, self.run_with(trust))
                self.assert_ran_nothing()
                self.assertFalse(self.trust_file().exists())

    def test_a_folder_that_cannot_be_written_refuses_the_start_in_plain_words(self) -> None:
        with patch("forgecommand.worker.pod.tempfile.mkstemp", side_effect=PermissionError(errno.EACCES, "denied")):
            code = self.run_with([{"sha256": self.digest, "pem": self.pem}])
        self.assertEqual(EXIT_REFUSED, code)
        self.assert_ran_nothing()
        self.assertTrue(any("could not store the certificates" in line for line in self.said), self.said)

    def test_no_trust_material_stores_nothing_and_does_not_refuse(self) -> None:
        for trust in ([], None):
            self.run_with(trust)
            self.assertFalse((self.root / TRUST_DIRECTORY).exists())
            self.assertFalse(any("certificates" in line for line in self.said), self.said)

    def test_a_stored_certificate_is_the_one_the_workers_policy_finds_through_its_own_root(self) -> None:
        self.run_with([{"sha256": self.digest, "pem": self.pem}])
        config = self.config(self.digest)
        policy = config.policy()
        self.assertEqual(self.root, policy.state_root)
        tls_context(policy, policy.tls[0])         # loads the stored pin: no refusal

    def config(self, digest: str) -> WorkerConfig:
        body = {"private_targets": ["10.0.0.0/24"], "tls": [{"address": "10.0.0.20", "port": 8443, "mode": "pinned", "pin_sha256": digest}]}
        return WorkerConfig(root=self.root, inference_network_policy=body)

    def test_a_standalone_worker_without_the_trust_file_refuses_and_names_the_missing_file(self) -> None:
        self.root.mkdir(mode=0o700)
        policy = self.config(self.digest).policy()
        with self.assertRaises(InferenceTargetRefused) as caught:
            tls_context(policy, policy.tls[0])
        self.assertIn(str(self.trust_file()), str(caught.exception))
        self.assertIn("nothing was sent", str(caught.exception))

    def test_a_worker_with_no_policy_has_none_and_a_bad_policy_is_refused_in_words(self) -> None:
        self.assertIsNone(WorkerConfig(root=self.root).policy())
        self.assertIsNone(WorkerConfig(root=self.root, inference_network_policy={}).policy())
        with self.assertRaises(ConfigurationError):
            WorkerConfig(root=self.root, inference_network_policy={"tls": "nope"}).policy()


class PodPatienceTests(unittest.TestCase):
    """S-P1 / S-W3: a pod whose controller cannot be reached for a moment keeps asking, with a growing wait, until the cluster's start window is used up."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.said: list[str] = []
        self.pauses: list[float] = []

    def seams(self, pause=None, **options) -> PodSeams:
        return PodSeams(say=self.said.append, pause=pause or (lambda seconds: self.pauses.append(seconds) or False), **options)

    def test_a_controller_that_cannot_be_reached_is_asked_again_within_the_start_window_and_then_the_pod_gives_up_in_plain_words(self) -> None:
        code = run_pod(pod_environ(Path(self.temp.name), closed_port()), seams=self.seams())
        self.assertEqual(EXIT_REFUSED, code)
        self.assertGreaterEqual(len(self.pauses), 2, "it asked more than once")
        self.assertLessEqual(sum(self.pauses), 4.0, "never longer than the start window the cluster gave it")
        self.assertTrue(any("could not reach the controller" in line and "Nothing was run" in line for line in self.said), self.said)

    def test_a_short_window_gives_up_sooner_and_a_sigterm_stops_the_asking_at_once(self) -> None:
        run_pod(pod_environ(Path(self.temp.name), closed_port(), FORGECOMMAND_POD_START_SECONDS="1"), seams=self.seams())
        self.assertLessEqual(sum(self.pauses), 1.0)
        termination = _Termination()
        self.pauses.clear()
        code = run_pod(pod_environ(Path(self.temp.name), closed_port(), FORGECOMMAND_POD_START_SECONDS="600"),
                       seams=self.seams(pause=lambda seconds: self.pauses.append(seconds) or termination.trigger() or False, termination=termination))
        self.assertEqual(EXIT_REFUSED, code)
        self.assertEqual(1, len(self.pauses), "the cluster ended the pod: it did not keep waiting")

    def test_the_spent_token_is_taken_out_of_the_process_environment_so_no_child_is_given_it(self) -> None:
        environ = pod_environ(Path(self.temp.name), closed_port())
        with patch.dict(os.environ, environ, clear=False):
            run_pod(None, seams=self.seams(pause=lambda seconds: True))
            self.assertNotIn("FORGECOMMAND_POD_TOKEN", os.environ)


class TerminationTests(unittest.TestCase):
    """B-W1 (pure parts): the cluster's SIGTERM stops the agent as an interrupt so the partial work is handed over; a signal that comes early is not lost."""

    def test_the_signal_reaches_the_runner_whether_it_comes_before_or_after_the_runner_exists(self) -> None:
        early = _Termination()
        early.trigger()
        runner = MagicMock()
        early.bind(runner)
        runner.interrupt.assert_called_once_with()
        late = _Termination()
        other = MagicMock()
        late.bind(other)
        other.interrupt.assert_not_called()
        late.trigger()
        other.interrupt.assert_called_once_with()

    def test_the_pod_gives_the_cluster_time_to_let_it_finish_and_stops_its_agent_before_the_deadline_kills_the_pod(self) -> None:
        pod = expected_pod_spec()
        self.assertEqual(spec.TERMINATION_GRACE_SECONDS, pod["terminationGracePeriodSeconds"])
        self.assertGreaterEqual(spec.TERMINATION_GRACE_SECONDS, 120)
        self.assertGreater(DEADLINE_MARGIN_SECONDS, spec.TERMINATION_GRACE_SECONDS, "the pod stops its agent earlier than the grace the cluster gives it")
        config = parse_config(BASE | {"active_deadline_seconds": 3600})
        now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
        row = {"issued_at": (now - timedelta(seconds=100)).isoformat(timespec="seconds")}
        self.assertEqual(3600 - 100 - DEADLINE_MARGIN_SECONDS, PodTokens._stop_after(row, now, config))
        late = {"issued_at": (now - timedelta(seconds=3500)).isoformat(timespec="seconds")}
        self.assertEqual(0, PodTokens._stop_after(late, now, config), "a pod that started late is told to stop at once, never a negative time")

    def test_a_forked_probe_child_ends_on_sigterm_at_once_and_never_sets_the_pods_termination(self) -> None:
        """SOL-MAX M-05: an endpoint probe is a forked child its parent ends with SIGTERM (then SIGKILL after 250 ms).  The pod's handler it inherits must not swallow the signal or set the
        pod's termination; in the pod itself the handler still ends the step."""
        import multiprocessing
        import signal
        saved = {number: signal.getsignal(number) for number in (signal.SIGTERM, signal.SIGINT)}
        for number, previous in saved.items():
            self.addCleanup(signal.signal, number, previous)
        termination = _Termination()
        install_signals(termination)
        child = multiprocessing.get_context("fork").Process(target=time.sleep, args=(30,))
        child.start()
        self.addCleanup(lambda: child.is_alive() and child.kill())
        time.sleep(0.2)                      # (the child is running with the inherited handler)
        child.terminate()
        child.join(2.0)
        self.assertFalse(child.is_alive(), "the probe child ended on SIGTERM, with no SIGKILL needed")
        self.assertEqual(-signal.SIGTERM, child.exitcode)
        self.assertFalse(termination.is_set(), "the child's signal did not tell the pod to stop")
        signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
        self.assertTrue(termination.is_set(), "in the pod itself the handler still ends the step")


class ContainmentTests(unittest.TestCase):
    """S-W1: hardening and the whole-pod stop of a pod-only agent."""

    def test_every_other_process_of_the_user_is_stopped_and_the_worker_and_the_ones_it_descends_from_are_not(self) -> None:
        table = {"1": {"Uid": "10001", "PPid": "0"}, "7": {"Uid": "10001", "PPid": "1"}, "20": {"Uid": "10001", "PPid": "7"}, "21": {"Uid": "10001", "PPid": "20"}, "22": {"Uid": "10001", "PPid": "1"},
                 "30": {"Uid": "0", "PPid": "1"}, "31": {"Uid": "10002", "PPid": "1"}}
        signalled: list[int] = []
        with patch("os.getpid", return_value=7), patch("os.getuid", return_value=10001), patch("os.listdir", return_value=list(table) + ["self", "net"]), \
                patch.object(pod_only, "_status_field", lambda pid, field: table.get(str(pid), {}).get(field)), patch("os.kill", lambda pid, sig: signalled.append(pid)), \
                patch("os.waitpid", side_effect=ChildProcessError), patch("time.sleep"):
            pod_only.stop_every_other_process()
        self.assertEqual({20, 21, 22}, set(signalled), "the agent's descendants and strays go; the worker, its parent, root's and another user's processes stay")

    def test_outside_a_pod_nothing_is_ever_stopped(self) -> None:
        # Process 1 belongs to the system on an ordinary machine: ending "every other process of this user" there would end the person's session.
        table = {"1": {"Uid": "0", "PPid": "0"}, "7": {"Uid": "1000", "PPid": "1"}, "20": {"Uid": "1000", "PPid": "1"}, "21": {"Uid": "1000", "PPid": "20"}}
        signalled: list[int] = []
        with patch("os.getpid", return_value=7), patch("os.getuid", return_value=1000), patch("os.listdir", return_value=list(table)), \
                patch.object(pod_only, "_status_field", lambda pid, field: table.get(str(pid), {}).get(field)), patch("os.kill", lambda pid, sig: signalled.append(pid)), \
                patch("os.waitpid", side_effect=ChildProcessError), patch("time.sleep"):
            self.assertEqual([], pod_only.stop_every_other_process())
        self.assertEqual([], signalled)

    def test_a_process_can_be_marked_not_dumpable(self) -> None:
        program = ("import ctypes,sys; sys.path.insert(0, %r); from forgecommand.runtime.pod_only import make_not_dumpable; "
                   "before=ctypes.CDLL(None).prctl(3,0,0,0,0); ok=make_not_dumpable(); after=ctypes.CDLL(None).prctl(3,0,0,0,0); print(before, ok, after)" % SRC)
        result = subprocess.run([sys.executable, "-c", program], capture_output=True, text=True, timeout=30)
        self.assertEqual("1 True 0", result.stdout.strip(), result.stderr)

    def test_the_attestation_belongs_to_one_step(self) -> None:
        attestation = pod_only.PodOnlyAttestation.issue(environ={pod_only.POD_MODE_ENVIRONMENT: "1"}, grant={"job_id": "job-1", "isolation": "pod-only"}, expected="pod-only")
        with tempfile.TemporaryDirectory() as directory:
            agent = Path(directory) / "agent"
            agent.write_text("#!/bin/sh\n")
            with self.assertRaises(pod_only.PodOnlyRefused) as caught:
                pod_only.build_launch(attestation, job_id="job-2", omp_executable=agent, worktree=Path(directory), configuration_root=Path(directory), state_dir=Path(directory), model_identity="m",
                                      runtime_limit=10, read_scope=[], write_scope=[], workspace_view=Path(directory) / "view")
        self.assertIn("different step", str(caught.exception))


class GrantRefusalTests(unittest.TestCase):
    """A grant the pod will not act on is reported to the controller (it used to raise outside the guarded run, so nobody was told)."""

    def test_a_pod_that_cannot_act_on_its_grant_says_so_once_and_ends(self) -> None:
        from forgecommand.worker.config import WorkerConfig
        from forgecommand.worker.runner import SingleJob, WorkerRunner
        calls: list[tuple[str, dict]] = []

        class Client:
            def post_json(self, path, body):
                calls.append((path, body))
                return MagicMock(status=200)
        with tempfile.TemporaryDirectory() as directory:
            config = WorkerConfig(root=Path(directory), controller="127.0.0.1:9", server_name="worker.example.test", concurrency=1, agent_executable="/opt/agent/bin/agent", endpoints=(),
                                  inference_network_policy=None, retention_days=1)
            grant = {"job_id": "mt-bad-1", "kind": "STEP", "dispatch_id": "mt-bad-1", "runner_id": "r", "attempt_id": "a", "lease_id": "l", "packet_sha256": "a" * 64, "base_sha": "b" * 40,
                     "inputs": [{"name": "packet", "sha256": "a" * 64, "bytes": 5}], "heartbeat_seconds": 15, "lease_seconds": 120, "endpoint": "local-model", "isolation": "pod-only"}
            runner = WorkerRunner(config, single=SingleJob(client=lambda: Client(), grant=grant), pod_only=None)       # (a regular worker's runner: it must refuse a pod-only grant)
            self.assertEqual(1, runner.run_single())
        self.assertEqual("/worker/v1/jobs/mt-bad-1/stopped", calls[0][0])
        self.assertEqual("failed", calls[0][1]["kind"])
        self.assertIn("only a single-job pod may run", calls[0][1]["proof"])


def attacker_redeems(world: KubeWorld, token: str, *, name: str, uid: str):
    from forgecommand.worker.client import ControllerClient
    from forgecommand.worker.identity import WorkerIdentity
    identity = WorkerIdentity(Path(world.temp.name) / "attacker" / "identity")
    identity.store_authority(world.controller.enrollment.authority.certificate_pem(), world.controller.enrollment.authority.fingerprint())
    client = ControllerClient("127.0.0.1", world.listener.port, authority_path=identity.authority_path, server_name="worker.example.test")
    return client.post_json("/worker/v1/pod/redeem", {"token": token, "certificate_request": identity.make_request(), "pod_name": name, "pod_uid": uid})


def job_token(world: KubeWorld, job_name: str) -> str:
    manifest = world.kube.jobs[job_name]
    return next(item["value"] for item in manifest["spec"]["template"]["spec"]["containers"][0]["env"] if item["name"] == "FORGECOMMAND_POD_TOKEN")


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class PendingPodTests(KubeWorld):
    def test_someone_who_has_read_a_pending_pods_specification_cannot_redeem_its_token_before_the_container_runs(self) -> None:
        """B-P1/B-K1: the pod's name, uid and token can be read from the Job and the pod objects; while the container has not started the controller gives nothing to anyone."""
        self.make_ready_cluster()
        self.kube.start_delay = 6.0
        task_id = self.plan_step("kube-thief")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM pod_job_tokens t JOIN worker_jobs j ON j.job_id=t.job_id WHERE j.task_id=?", (task_id,)) != [], message="the Job to be made")
        job = self.job_for(task_id)
        name = self.token_for(job["job_id"])["job_name"]
        self.wait_for(lambda: any(pod["metadata"]["name"].startswith(name) for pod in self.kube.pods.values()), 30, "the pod to exist")
        pod = next(pod for pod in self.kube.pods.values() if pod["metadata"]["name"].startswith(name))
        self.assertEqual("Pending", pod["status"]["phase"])
        answer = attacker_redeems(self, job_token(self, name), name=pod["metadata"]["name"], uid=pod["metadata"]["uid"])
        self.assertEqual((503, "pod_unverified"), (answer.status, answer.error()[0]))
        self.assertEqual(("OFFERED", "ISSUED"), (self.job_for(task_id)["state"], self.token_for(job["job_id"])["state"]))
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM machine_certificates WHERE job_id=?", (job["job_id"],)))
        self.pump(lambda: self.job_for(task_id)["state"] in ("GRANTED", "ACCEPTED"), seconds=60, message="the real pod to get its credential once it runs")
        self.assertEqual("REDEEMED", self.token_for(job["job_id"])["state"])


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class InjectedContainerTests(KubeWorld):
    def test_a_pod_with_a_container_a_webhook_added_is_not_given_its_credential_and_the_step_says_why(self) -> None:
        """S-K2: an extra container (injected sidecar) can read the pod's environment and share its network; such a pod is not the pod the controller made."""
        self.make_ready_cluster()
        self.kube.pod_extra = lambda pod: pod["spec"]["containers"].append({"name": "mesh-proxy", "image": "registry.example.test/proxy:1"})
        task_id = self.plan_step("kube-sidecar")
        self.pump(lambda: self.job_for(task_id)["state"] == "STOPPED", seconds=90, message="the step to be stopped")
        job = self.job_for(task_id)
        self.assertIn("containers the controller did not ask for", job["stop_proof"])
        self.assertEqual([], self.controller.db.query("SELECT 1 FROM machine_certificates WHERE job_id=?", (job["job_id"],)))
        self.assertEqual("VOID", self.token_for(job["job_id"])["state"])


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class EndedByTheClusterTests(KubeWorld):
    def setUp(self) -> None:
        super().setUp()
        self.make_ready_cluster()

    def partial_step(self, name: str) -> str:
        task_id = self.plan_step(name, "PARTIAL change then wait")
        self.pump(lambda: self.run_state(task_id) == "RUNNING", seconds=90, message="the agent to be running in the pod")
        time.sleep(2.0)                    # the agent writes its partial change just after it starts
        return task_id

    def assert_partial_work_handed_over(self, task_id: str) -> None:
        job = self.job_for(task_id)
        self.assertEqual(("STOPPED", "interrupt"), (job["state"], job["stop_kind"]))
        self.assertTrue(self.controller.db.query("SELECT 1 FROM worker_job_artifacts WHERE job_id=? AND name='partial'", (job["job_id"],)), "the partial work was uploaded before the pod went")
        self.pump(lambda: bool(self.controller.db.query("SELECT 1 FROM recovered_work WHERE state='IMPORTED'")), seconds=60, message="the partial work to be imported")
        recovered = dict(self.controller.db.query("SELECT * FROM recovered_work")[0])
        self.assertEqual(["feature.py"], json.loads(recovered["changed_files_json"]))
        self.assertTrue(recovered["quarantine_ref"].startswith("refs/forgecommand/quarantine/"), "kept as quarantined evidence, never applied")

    def test_when_the_cluster_ends_the_pod_with_sigterm_the_partial_work_is_handed_over_first(self) -> None:
        """B-W1: a drain, an eviction, preemption or the deadline sends SIGTERM; the worker (the pod's first process) used to ignore it and the only copy of the work died with the pod."""
        task_id = self.partial_step("kube-sigterm")
        name = self.token_for(self.job_for(task_id)["job_id"])["pod_name"]
        self.terminations[name].trigger()                       # what the SIGTERM handler of the pod process does
        self.pump(lambda: self.job_for(task_id)["state"] == "STOPPED", seconds=60, message="the step to be stopped with its partial work")
        self.assert_partial_work_handed_over(task_id)
        self.pump(lambda: self.pod_results.get(name) is not None, seconds=30, message="the pod to end")
        self.assertEqual(0, self.pod_results[name], "the pod ended by itself, having handed everything over")

    def test_a_pod_stops_its_own_agent_a_safe_margin_before_the_jobs_deadline_and_hands_the_work_over(self) -> None:
        """B-W1: nothing made the agent's time fit inside the Job's deadline; the controller tells the pod how much of the deadline is left and the pod interrupts itself before it."""
        with patch("forgecommand.pod_tokens.DEADLINE_MARGIN_SECONDS", 3600 - 8):          # leaves the pod about eight seconds of agent time
            task_id = self.plan_step("kube-deadline-margin", "PARTIAL change then wait")
            self.pump(lambda: self.job_for(task_id)["state"] == "STOPPED", seconds=120, message="the pod to stop itself before the deadline")
        self.assert_partial_work_handed_over(task_id)

    def test_a_deadline_the_cluster_enforces_without_warning_is_still_reported_in_the_clusters_words(self) -> None:
        task_id = self.partial_step("kube-killed")
        name = self.token_for(self.job_for(task_id)["job_id"])["pod_name"]
        self.kube.kill_pod(name, "DeadlineExceeded")
        self.pump(lambda: self.job_for(task_id)["state"] == "STOPPED", seconds=60, message="the step to be stopped")
        self.assertIn("DeadlineExceeded", self.job_for(task_id)["stop_proof"])


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class CapacityTests(KubeWorld):
    def set_concurrency(self, count: int) -> None:
        row = self.controller.db.query("SELECT approval_json FROM machine_identities WHERE machine_id=?", (CLUSTER,))[0][0]
        approval = json.loads(row)
        approval["concurrency"] = count
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET approval_json=? WHERE machine_id=?", (json.dumps(approval), CLUSTER))

    def test_a_silent_pod_keeps_its_place_until_the_cluster_confirms_it_is_gone(self) -> None:
        """S-K1: the controller moves on from a silent pod (its claim is released) but the pod may still run; no new pod starts beyond the approved number until the old one is gone."""
        self.make_ready_cluster()
        self.set_concurrency(1)
        first = self.plan_step("kube-silent-a", "HANG until told to stop")
        self.pump(lambda: self.run_state(first) == "RUNNING", seconds=90, message="the first agent to be running")
        self.kube.refuse_deletes = True               # the cluster will not remove the Job: its pod may still be running
        job_id = self.job_for(first)["job_id"]
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='SILENT',silent_at='t' WHERE job_id=?", (job_id,))
            connection.execute("UPDATE capability_claims SET state='RELEASED' WHERE task_id=? AND state='ACTIVE'", (first,))
        self.assertEqual(1, self.adapter.pods_in_flight(CLUSTER))
        second = self.plan_step("kube-silent-b")
        with self.assertRaises(ConductorError) as caught:
            self.controller.dispatch_task(second)
        self.assertIn("already holds 1 pod", str(caught.exception))
        self.assertIn("Nothing was started", str(caught.exception))
        self.assertEqual("READY", self.task_state(second))
        self.kube.refuse_deletes = False
        self.pump(lambda: self.token_for(job_id)["job_gone_at"] is not None, seconds=60, message="the silent pod to be removed and confirmed gone")
        self.assertIsNone(self.adapter.capacity_words(CLUSTER), "there is room again")

    def test_the_check_pod_and_a_test_jobs_pod_count_against_the_limit(self) -> None:
        """S-M2: a probe pod or a retest pod beside running steps would run more pods than the cluster was approved for."""
        self.make_ready_cluster()
        self.set_concurrency(1)
        first = self.plan_step("kube-busy", "HANG until told to stop")
        self.pump(lambda: self.run_state(first) == "RUNNING", seconds=90, message="the agent to be running")
        probes = [name for name in self.kube.jobs if name.startswith("fc-probe-")]
        with self.assertRaises(ConductorError) as caught:
            self.check_cluster()
        self.assertIn("Nothing was checked or recorded", str(caught.exception))
        self.assertEqual(probes, [name for name in self.kube.jobs if name.startswith("fc-probe-")], "no probe pod was made")
        self.assertEqual(1, self.controller.db.query("SELECT COUNT(*) FROM cluster_checks WHERE kind='CHECK'")[0][0], "the busy check recorded nothing (the earlier passing check is the only one)")
        # a retest job offered while the limit is full waits for room
        self.controller.cancel_task(first)
        self.pump(lambda: self.task_state(first) == "CANCELED", seconds=90, message="the step to be gone")
        self.assertTrue(self.check_cluster()["passed"])


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class TestJobChecksTests(KubeWorld):
    def test_a_test_jobs_pod_is_launched_only_after_the_same_policy_check_a_step_gets(self) -> None:
        """S-K4: launch_offered_tests skipped the policy check and the dry run, and clusters waiting for their test job were not watched for a changed policy."""
        self.ready_to_check()
        self.assertTrue(self.check_cluster()["passed"])
        config = self.controller.clusters.current(CLUSTER).config
        wider = spec.build_network_policy(config, CLUSTER)
        wider["spec"]["egress"].append({"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]})
        self.kube.policies[spec.policy_name(CLUSTER)] = wider            # the policy was widened after the check passed, before the test job's pod
        before = set(self.kube.jobs)
        self.approve_cluster(trust_zone="restricted")
        for _ in range(3):
            self.controller.reconcile_worker_machines()
        self.assertEqual(before, set(self.kube.jobs), "no pod was made while the network policy is not the expected one")
        self.assertIn(CLUSTER, self.adapter.verify_policies() + [CLUSTER], "the cluster awaiting its test job is verified by the maintenance pass")
        standing = self.controller.clusters.standing(CLUSTER)
        self.assertIn("network policy is not the one expected", " ".join(standing["reasons"]))
        self.apply_policy()                                              # put right
        self.pump(lambda: self.cluster_row()["state"] == "APPROVED", seconds=120, message="the test job to run and pass once the policy is right")


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class SmallerFixesTests(KubeWorld):
    def test_a_moments_trouble_creating_the_job_is_retried_at_once_not_waited_out_for_the_whole_start_window(self) -> None:
        self.make_ready_cluster()
        self.kube.fail_creates = 2
        task_id = self.plan_step("kube-create-retry")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM pod_job_tokens t JOIN worker_jobs j ON j.job_id=t.job_id WHERE j.task_id=?", (task_id,)) != [], message="the Job to be made")
        job = self.job_for(task_id)
        self.assertEqual(0, self.kube.fail_creates, "the first two creations were answered 503")
        self.assertIn(self.token_for(job["job_id"])["job_name"], self.kube.jobs)
        self.assertNotEqual("WITHDRAWN", job["state"])

    def test_a_job_seen_gone_is_not_asked_about_again(self) -> None:
        self.make_ready_cluster()
        calls: list[str] = []

        def forbidden(cluster_id):
            calls.append(cluster_id)
            raise AssertionError("the cluster was asked again")
        self.adapter.gateway = forbidden
        self.assertTrue(self.adapter._ensure_gone({"cluster_id": CLUSTER, "job_name": "fc-job-x", "job_id": "j", "job_gone_at": "2026-01-01T00:00:00+00:00"}))
        self.assertEqual([], calls)

    def test_the_isolation_cannot_change_once_an_approval_is_recorded_even_before_the_test_job_has_passed(self) -> None:
        self.ready_to_check()
        self.assertTrue(self.check_cluster()["passed"])
        self.approve_cluster(trust_zone="restricted")
        self.assertEqual("QUARANTINED", self.cluster_row()["state"])
        with self.assertRaises(ConductorError) as caught:
            self.controller.cluster_change(CLUSTER, self.config_text(isolation="pod-only"), actor="admin", reason="x")
        self.assertIn("revoke it and add it again", str(caught.exception))

    def test_cluster_show_says_which_version_the_approval_was_made_for_when_a_newer_one_exists(self) -> None:
        self.make_ready_cluster()
        self.assertNotIn("approval_note", self.controller.cluster_show(CLUSTER))
        self.controller.cluster_change(CLUSTER, self.config_text(active_deadline_seconds=1800), actor="admin", reason="a shorter deadline")
        shown = self.controller.cluster_show(CLUSTER)
        self.assertEqual(1, shown["approved_configuration_version"])
        self.assertIn("approved for configuration version 1; version 2 is the current one", shown["approval_note"])
        from forgecommand.render import _cluster_line
        self.assertTrue(any("approved for configuration version 1" in line for line in _cluster_line(shown)))


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class MachinesSectionTests(KubeWorld):
    def test_one_cluster_whose_configuration_cannot_be_read_does_not_break_the_machines_section(self) -> None:
        from forgecommand.admin_machines import AdminMachineSections
        from forgecommand.kube_config import ClusterConfigError
        import forgecommand.kube_cluster as kube_cluster
        self.ready_to_check()
        self.controller.cluster_add("example-second", self.config_text(), actor="admin", reason="a second cluster")
        probe = AdminMachineSections.__new__(AdminMachineSections)
        probe.db, probe._clock = self.controller.db, lambda: datetime.now(UTC)
        real = kube_cluster.describe_cluster

        def broken(database, store, cluster_id, **options):
            if cluster_id == "example-second":
                raise ClusterConfigError("The stored configuration is not readable.")
            return real(database, store, cluster_id, **options)
        with patch.object(kube_cluster, "describe_cluster", broken):
            shown = probe._clusters_overview()
        by_id = {item["cluster_id"]: item for item in shown}
        self.assertEqual({CLUSTER, "example-second"}, set(by_id))
        self.assertTrue(by_id["example-second"]["unreadable"])
        self.assertIn("not readable", by_id["example-second"]["problem"])
        self.assertNotIn("unreadable", by_id[CLUSTER])

    def test_the_cluster_commands_name_the_administrator_where_only_an_administrator_may_act(self) -> None:
        self.ready_to_check()
        result = self.check_cluster()
        self.assertIn("--actor operator", " ".join(result["next"]), "a sandbox cluster may be approved by an operator")
        from forgecommand.render import _approve_hint
        self.assertIn("--actor admin", _approve_hint(CLUSTER, "pod-only"))
        self.assertIn("--actor operator", _approve_hint(CLUSTER, "sandbox"))


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class PendingPodOnlyTests(KubeWorld):
    isolation = "pod-only"
    measured_user_namespace = False

    def test_a_pod_only_step_is_marked_lower_trust_before_its_pod_has_reported(self) -> None:
        """S-M4: the marking came only from the isolation the pod measured, so a pending, unschedulable or refused pod-only step was not marked."""
        self.make_ready_cluster()
        manifest = self.controller.machines.show_machine(CLUSTER)
        self.assertEqual(["worker", "kubernetes", "lower-trust"], manifest["manifest"]["payload"]["capability_tags"], "S-M1: a cluster says what it is; a plain worker is only 'worker'")
        self.kube.unschedulable = True
        task_id = self.plan_step("kube-pod-only-pending")
        self.pump(lambda: self.controller.db.query("SELECT 1 FROM worker_jobs WHERE task_id=?", (task_id,)) != [], message="the step to be offered")
        job = self.job_for(task_id)
        self.assertIsNone(job["isolation"], "the pod has not reported anything")
        attempt_id = str(self.controller.db.query("SELECT attempt_id FROM attempts WHERE task_id=?", (task_id,))[0][0])
        view = cluster_view_for_attempt(self.controller.db, attempt_id)
        self.assertEqual((True, "lower trust: no user namespace"), (view["lower_trust"], view["lower_trust_words"]))
        from forgecommand import attention
        with self.controller.db.transaction(immediate=False) as connection:
            summary = attention.approval_summary(connection, self.controller.settings, task_id)
        self.assertTrue(summary["execution"]["lower_trust"])


if __name__ == "__main__":
    unittest.main()
