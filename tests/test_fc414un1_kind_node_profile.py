"""FC-41.4 UN1 slice 5a: the pod-profile answer (default, Kubernetes version gate) and the kind node step.

Fakes only: a ``Cluster`` whose ``run`` answers from a table of fake nodes and records every argument list, and a small stand-in for the step's context.  No test reaches a
cluster, a container engine, kind, a network or a port.
"""
from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from unittest.mock import patch

from forgecommand import setup_kubernetes as sk
from forgecommand import setup_kubernetes_nodes as nodes
from forgecommand.setup_wizard import Step, WizardError

PROFILE_TEXT = '{"defaultAction": "SCMP_ACT_ERRNO"}\n'
PROFILE_DIGEST = hashlib.sha256(PROFILE_TEXT.encode()).hexdigest()
DMI = "/sys/devices/virtual/dmi/id"
NODE_FILE = "/var/lib/kubelet/seccomp/forgecommand/check-sandbox.json"


def mountinfo(mounts: Sequence[str]) -> str:
    lines = ["22 28 0:21 / /proc rw,nosuid,nodev,noexec - proc proc rw", "23 28 0:22 / /sys rw,nosuid,nodev,noexec - sysfs sysfs rw",
             f"24 23 0:22 /devices/virtual/dmi/identity {DMI}-identity rw - sysfs sysfs rw"]        # a decoy: a folder that only starts with the same letters
    lines += [f"{40 + index} 28 8:1 /host/file{index} {point} ro,relatime - ext4 /dev/sda1 rw" for index, point in enumerate(mounts)]
    return "\n".join(lines) + "\n"


class FakeCluster(sk.Cluster):
    """Every argument list is recorded; nodes answer from ``state`` (name -> {"profile": bool, "mounts": [mount points]})."""

    def __init__(self, context: str, state: dict[str, dict], *, version: str | None = None, env: dict[str, str] | None = None) -> None:
        super().__init__(context=context, env=env or {})
        self.calls: list[list[str]] = []
        self.state = state
        self.version = version
        self.fail: dict[tuple[str, ...], tuple[int, str]] = {}
        self.broken_mountinfo = False

    def run(self, argv: Sequence[str]) -> tuple[int, str, str]:
        argv = list(argv)
        self.calls.append(argv)
        for prefix, answer in self.fail.items():
            if tuple(argv[: len(prefix)]) == prefix:
                return answer[0], "", answer[1]
        if argv[:2] == ["kubectl", "--context"] and argv[3:6] == ["version", "-o", "json"]:
            return (0, self.version, "") if self.version is not None else (1, "", "Unable to connect to the server")
        if argv[:3] == ["kind", "get", "nodes"]:
            return 0, "\n".join(self.state) + "\n", ""
        engine, verb, node, *rest = argv
        assert engine in ("docker", "podman"), argv
        if verb == "cp":
            self.state[rest[0].split(":")[0]]["profile"] = Path(node).read_text() == PROFILE_TEXT
            return 0, "", ""
        held = self.state[node]
        if rest[:1] == ["cat"]:
            return (1, "", "container is not running") if self.broken_mountinfo else (0, mountinfo(held["mounts"]), "")
        if rest[:1] == ["sha256sum"]:
            return (0, f"{PROFILE_DIGEST}  {NODE_FILE}\n", "") if held["profile"] else (1, "", "No such file or directory")
        if rest[:1] == ["umount"]:
            held["mounts"].remove(rest[1])
            return 0, "", ""
        return 0, "", ""      # mkdir -p

    def writes(self) -> list[list[str]]:
        return [call for call in self.calls if call[1:2] == ["cp"] or any(word in call for word in ("mkdir", "umount"))]


class FakeContext:
    """The part of a step's context the two steps use: answers, the yes, and what was said."""

    def __init__(self, *, answers: dict[str, object] | None = None, yes: bool = False) -> None:
        self.answers, self.yes = answers or {}, yes
        self.said: list[str] = []
        self.commands: list[str] = []
        self.asked: dict[str, tuple[str, object]] = {}
        self.choice_asked: dict[str, bool] = {}

    def say(self, text: str = "") -> None:
        self.said.append(text)

    def say_commands(self, *commands: str) -> None:
        self.commands.extend(commands)

    def value(self, key: str, prompt: str, *, default: str | None = None) -> str:
        self.asked[key] = (prompt, default)
        return str(self.answers.get(key, default))

    def choice(self, key: str, prompt: str, *, default: bool = False) -> bool:
        self.choice_asked[key] = default
        self.said.append(prompt)
        return self.yes


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.chart = root / "deploy" / "helm" / "forgecommand"
        self.chart.mkdir(parents=True)
        (self.chart / "Chart.yaml").write_text("name: forgecommand\n")
        self.profile = root / "deploy" / "security" / "seccomp" / "forgecommand-check-sandbox.json"
        self.profile.parent.mkdir(parents=True)
        self.profile.write_text(PROFILE_TEXT)
        patcher = patch.object(nodes, "PACKAGED_PROFILE", self.profile)
        patcher.start()
        self.addCleanup(patcher.stop)

    def step(self, cluster: FakeCluster, name: str, sandbox: str = "pod-profile") -> Step:
        choices = sk.Choices(namespace="forge", chart=str(self.chart), sandbox=sandbox)
        return {step.name: step for step in sk.kubernetes_steps(cluster, choices)}[name]


def version_json(major: str, minor: str) -> str:
    return json.dumps({"clientVersion": {"major": "1", "minor": "34"}, "serverVersion": {"major": major, "minor": minor}})


class QuestionTests(Base):
    def ask(self, cluster: FakeCluster, answers: dict[str, object] | None = None) -> FakeContext:
        context = FakeContext(answers={"model_placement": "none", **(answers or {})})
        self.step(cluster, "cluster-choices", sandbox="").act(context)
        return context

    def test_pod_profile_is_the_default_and_the_text_names_both_answers(self) -> None:
        context = self.ask(FakeCluster("dev-context", {}, version=version_json("1", "33")))
        prompt, default = context.asked["check_sandbox"]
        self.assertEqual("pod-profile", default)
        self.assertEqual("Check isolation: pod-profile or job", prompt)
        text = " ".join(context.said)
        for words in ("Kubernetes 1.33 or newer", "implementation work", "checks only", "stops at the agent step"):
            self.assertIn(words, text)

    def test_the_version_gate_edges(self) -> None:
        for major, minor, allowed in (("1", "32", False), ("1", "33", True), ("1", "33+", True), ("1", "34", True), ("1", "9", False), ("2", "0", True)):
            with self.subTest(minor=minor, major=major):
                cluster = FakeCluster("dev-context", {}, version=version_json(major, minor))
                if allowed:
                    self.ask(cluster)
                else:
                    with self.assertRaises(WizardError) as caught:
                        self.ask(cluster)
                    self.assertIn("pod-profile needs 1.33 or newer", str(caught.exception))
                    self.assertIn("nothing was installed", str(caught.exception))
                    self.assertIn("job: checks only", str(caught.exception))

    def test_an_unreadable_version_is_refused(self) -> None:
        bad = (None, "", "not json", "[]", json.dumps({"clientVersion": {}}), json.dumps({"serverVersion": {"major": "1"}}), json.dumps({"serverVersion": {"major": "1", "minor": "x3"}}),
               json.dumps({"serverVersion": {"major": "1", "minor": "33; rm"}}))
        for version in bad:
            with self.subTest(version=version):
                with self.assertRaises(WizardError) as caught:
                    self.ask(FakeCluster("dev-context", {}, version=version))
                self.assertIn("could not be read", str(caught.exception))
                self.assertIn("nothing was installed", str(caught.exception))

    def test_the_job_answer_never_asks_for_the_version(self) -> None:
        cluster = FakeCluster("dev-context", {}, version=None)
        self.ask(cluster, {"check_sandbox": "job"})
        self.assertEqual([], cluster.calls)

    def test_a_stored_answer_of_either_value_is_still_accepted(self) -> None:
        self.assertEqual(("job", "pod-profile"), sk.SANDBOXES)


def two_nodes(*, profile: bool = False, mounts: Sequence[str] = ()) -> dict[str, dict]:
    return {name: {"profile": profile, "mounts": list(mounts)} for name in ("t-control-plane", "t-worker")}


class KindNodeStepTests(Base):
    MOUNTS = (f"{DMI}/product_name", f"{DMI}/product_uuid", f"{DMI}/product_serial")

    def kind(self, state: dict[str, dict], **extra) -> FakeCluster:
        return FakeCluster("kind-t", state, **extra)

    def test_the_check_passes_when_the_digests_match_and_no_dmi_mount_is_left(self) -> None:
        cluster = self.kind(two_nodes(profile=True))
        result = self.step(cluster, "cluster-kind-node-profile").check(FakeContext())
        self.assertTrue(result.done, result.reason)
        self.assertEqual([], cluster.writes())
        self.assertIn(["docker", "exec", "t-worker", "sha256sum", NODE_FILE], cluster.calls)
        self.assertIn(["docker", "exec", "t-worker", "cat", "/proc/1/mountinfo"], cluster.calls)

    def test_the_check_fails_naming_the_node_that_lacks_the_file_or_still_has_a_mount(self) -> None:
        state = two_nodes(profile=True)
        state["t-worker"]["profile"] = False
        result = self.step(self.kind(state), "cluster-kind-node-profile").check(FakeContext())
        self.assertFalse(result.done)
        self.assertIn("t-worker", result.reason)
        self.assertNotIn("t-control-plane", result.reason)
        result = self.step(self.kind(two_nodes(profile=True, mounts=[f"{DMI}/product_uuid"])), "cluster-kind-node-profile").check(FakeContext())
        self.assertFalse(result.done)

    def test_a_file_with_another_digest_does_not_count(self) -> None:
        self.profile.write_text(PROFILE_TEXT + " ")        # the bundle's file changed; the nodes hold the old one
        result = self.step(self.kind(two_nodes(profile=True)), "cluster-kind-node-profile").check(FakeContext())
        self.assertFalse(result.done)

    def test_the_act_runs_mkdir_cp_and_the_unmounts_read_from_the_mount_table_then_checks_again(self) -> None:
        cluster = self.kind(two_nodes(mounts=self.MOUNTS))
        context = FakeContext(yes=True)
        self.step(cluster, "cluster-kind-node-profile").act(context)
        self.assertFalse(context.choice_asked["kind_node_profile"])                 # the default is no
        writes = cluster.writes()
        expected: list[list[str]] = []
        for name in ("t-control-plane", "t-worker"):
            expected += [["docker", "exec", name, "mkdir", "-p", "/var/lib/kubelet/seccomp/forgecommand"],
                         ["docker", "cp", str(self.profile), f"{name}:{NODE_FILE}"],
                         *(["docker", "exec", name, "umount", point] for point in reversed(self.MOUNTS))]
        self.assertEqual(expected, writes)
        self.assertEqual(len(expected), len(context.commands))                         # every command was shown first
        self.assertTrue(all(state["profile"] and not state["mounts"] for state in cluster.state.values()))
        last_write = max(index for index, call in enumerate(cluster.calls) if call in expected)
        self.assertTrue(any(call[3:4] == ["cat"] for call in cluster.calls[last_write:]))      # a fresh check after the writes
        self.assertNotIn(f"{DMI}-identity", " ".join(" ".join(call) for call in writes))        # the look-alike folder is not unmounted

    def test_the_engine_kind_runs_on_is_used(self) -> None:
        cluster = self.kind(two_nodes(profile=True, mounts=[f"{DMI}/product_uuid"]), env={"KIND_EXPERIMENTAL_PROVIDER": "podman"})
        self.step(cluster, "cluster-kind-node-profile").act(FakeContext(yes=True))
        self.assertTrue({call[0] for call in cluster.calls if call[0] != "kind"} == {"podman"})

    def test_an_engine_other_than_docker_or_podman_is_refused_before_any_write(self) -> None:
        cluster = self.kind(two_nodes(), env={"KIND_EXPERIMENTAL_PROVIDER": "nerdctl"})
        with self.assertRaises(WizardError):
            self.step(cluster, "cluster-kind-node-profile").act(FakeContext(yes=True))
        self.assertEqual([], cluster.calls)

    def test_a_no_stops_with_the_resume_command_and_writes_nothing(self) -> None:
        cluster = self.kind(two_nodes(mounts=self.MOUNTS))
        context = FakeContext(yes=False)
        with self.assertRaises(WizardError) as caught:
            self.step(cluster, "cluster-kind-node-profile").act(context)
        self.assertIn(sk.RESUME_COMMAND, str(caught.exception))
        self.assertIn("nothing was written", str(caught.exception))
        self.assertEqual([], cluster.writes())
        self.assertTrue(context.commands)                                              # the commands were still shown before the question

    def test_nothing_is_done_when_the_nodes_are_already_ready(self) -> None:
        cluster = self.kind(two_nodes(profile=True))
        context = FakeContext(yes=True)
        self.step(cluster, "cluster-kind-node-profile").act(context)
        self.assertEqual({}, context.choice_asked)
        self.assertEqual([], cluster.writes())

    def test_a_missing_profile_file_is_a_plain_refusal_for_check_and_act(self) -> None:
        self.profile.unlink()
        cluster = self.kind(two_nodes())
        step = self.step(cluster, "cluster-kind-node-profile")
        for call in (lambda: step.check(FakeContext()), lambda: step.act(FakeContext(yes=True))):
            with self.assertRaises(WizardError) as caught:
                call()
            self.assertIn("forgecommand-check-sandbox.json", str(caught.exception))
            self.assertIn("nothing was changed", str(caught.exception))
        self.assertEqual([], cluster.calls)

    def test_a_packaged_chart_still_finds_the_profile_the_program_ships(self) -> None:
        packaged = Path(self.tmp.name) / "forgecommand-0.1.0.tgz"
        packaged.write_bytes(b"x")
        cluster = self.kind(two_nodes())
        choices = sk.Choices(namespace="forge", chart=str(packaged), sandbox="pod-profile")
        step = {item.name: item for item in sk.kubernetes_steps(cluster, choices)}["cluster-kind-node-profile"]
        self.assertFalse(step.check(FakeContext()).done)

    def test_the_shipped_profile_is_the_deploy_profile_byte_for_byte(self) -> None:
        patch.stopall()
        repo = Path(__file__).resolve().parents[1]
        self.assertEqual((repo / "deploy" / "security" / "seccomp" / "forgecommand-check-sandbox.json").read_bytes(), nodes.profile_file().read_bytes())

    def test_an_unreadable_mount_table_is_refused_and_nothing_is_written(self) -> None:
        cluster = self.kind(two_nodes())
        cluster.broken_mountinfo = True
        with self.assertRaises(WizardError) as caught:
            self.step(cluster, "cluster-kind-node-profile").act(FakeContext(yes=True))
        self.assertIn("mount list", str(caught.exception))
        self.assertEqual([], cluster.writes())

    def test_a_failing_write_stops_before_any_unmount(self) -> None:
        cluster = self.kind(two_nodes())
        cluster.fail[("docker", "cp")] = (1, "no space left")
        with self.assertRaises(WizardError) as caught:
            self.step(cluster, "cluster-kind-node-profile").act(FakeContext(yes=True))
        self.assertIn("no space left", str(caught.exception))
        self.assertEqual([], [call for call in cluster.calls if "umount" in call])      # nothing is unmounted after a failed copy

    def test_non_kind_contexts_and_the_job_answer_skip_the_step(self) -> None:
        for cluster, sandbox in ((FakeCluster("dev-context", two_nodes()), "pod-profile"), (self.kind(two_nodes()), "job")):
            with self.subTest(context=cluster.context, sandbox=sandbox):
                step = self.step(cluster, "cluster-kind-node-profile", sandbox)
                self.assertTrue(step.check(FakeContext()).done)
                step.act(FakeContext(yes=True))
                self.assertEqual([], cluster.calls)

    def test_the_mount_points_are_read_from_the_table_and_decoded(self) -> None:
        text = mountinfo([f"{DMI}/product_uuid", f"{DMI}/odd\\040name", DMI])
        self.assertEqual([f"{DMI}/product_uuid", f"{DMI}/odd name", DMI], nodes.dmi_mount_points(text))
        self.assertEqual([], nodes.dmi_mount_points("garbage\n\n1 2\n"))

    def test_the_step_sits_after_the_settings_and_before_the_release(self) -> None:
        names = [step.name for step in sk.kubernetes_steps(FakeCluster("kind-t", {}), sk.Choices(chart=str(self.chart)))]
        self.assertEqual(names.index("cluster-values") + 1, names.index("cluster-kind-node-profile"))
        self.assertEqual(names.index("cluster-kind-node-profile") + 2, names.index("cluster-release"))        # the real-cluster node step (5b) sits between


class ReconfigureCluster(FakeCluster):
    """A deployed, stamped release as helm and kubectl report it; every upgrade is recorded.  Everything else answers as the node fake does."""

    def __init__(self, *args, state_root: Path, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.state_root = state_root

    def run(self, argv: Sequence[str]) -> tuple[int, str, str]:
        if argv[0] == "kubectl" and "exec" in argv[:5]:       # the pause, the drain and the status the reconfigure asks first (P4-09): the controller answers and no worker runs
            self.calls.append(list(argv))
            return 0, json.dumps({"active_worker_count": 0}), ""
        if argv[0] != "helm":
            return super().run(argv)
        self.calls.append(list(argv))
        if "status" in argv:
            return 0, json.dumps({"info": {"status": "deployed"}, "version": 1}), ""
        if "get" in argv:
            stamp = json.loads((self.state_root / sk.STAMP_RECORD).read_text())["stamp"]
            saved = self.state_root / sk.VALUES_NAME
            body = json.loads(saved.read_text()) if saved.exists() else {}       # the release holds what the setup last applied
            body["podAnnotations"] = {sk.STAMP_ANNOTATION: stamp}
            return 0, json.dumps(body), ""
        return 0, "", ""

    def upgrades(self) -> list[int]:
        return [index for index, call in enumerate(self.calls) if call[0] == "helm" and "upgrade" in call]


class ReconfigureContext(FakeContext):
    def __init__(self, state_root: Path, *, answers: dict[str, object], yes: bool = True, upgrade: bool = True) -> None:
        super().__init__(answers=answers, yes=yes)
        self.state_root, self.upgrade = state_root, upgrade

    def confirm_plan(self, prompt: str, *, verb: str) -> bool:
        return self.upgrade


class ReconfigureNodeTests(Base):
    """FC-41.4 row 6a: a reconfigure that turns the check profile on puts it on the nodes first, as a fresh install does."""

    def reconfigure(self, cluster_name: str, sandbox: str, state: dict[str, dict], *, yes: bool = True) -> tuple[ReconfigureCluster, ReconfigureContext, bool]:
        """Run the pod's reconfigure request; the last value is whether it stopped with a plain refusal."""
        root = Path(self.tmp.name) / "state"
        cluster = ReconfigureCluster(cluster_name, state, version=version_json("1", "34"), state_root=root)
        choices = sk.Choices(namespace="forge", chart=str(self.chart), storage_checked=True)
        applied = sk.Choices(namespace="forge", placement="none", sandbox="job", image={"repository": "team/forgecommand", "digest": "sha256:" + "b" * 64})
        sk._write_private(root, sk.VALUES_NAME, json.dumps(sk.build_values(applied, sk._stamp(root, cluster, choices))))  # noqa: SLF001 - the test writes the stored values the setup would have left; what this setup last applied to the release
        context = ReconfigureContext(root, answers={"model_placement": "none", "check_sandbox": sandbox}, yes=yes)
        try:
            sk.HOST_ACTION_HANDLERS["reconfigure"](cluster, choices, context)
        except WizardError:
            return cluster, context, True
        return cluster, context, False

    def test_an_unready_kind_node_gets_the_profile_before_the_upgrade_after_a_yes(self) -> None:
        cluster, context, refused = self.reconfigure("kind-t", "pod-profile", two_nodes(mounts=KindNodeStepTests.MOUNTS))
        self.assertFalse(refused)
        writes, (upgrade,) = cluster.writes(), cluster.upgrades()
        self.assertTrue(writes)
        self.assertTrue(all(cluster.calls.index(write) < upgrade for write in writes))
        self.assertIn("kind_node_profile", context.choice_asked)
        self.assertTrue(all(state["profile"] and not state["mounts"] for state in cluster.state.values()))

    def test_a_no_to_the_kind_node_question_writes_nothing_and_does_not_upgrade(self) -> None:
        cluster, _context, refused = self.reconfigure("kind-t", "pod-profile", two_nodes(), yes=False)
        self.assertTrue(refused)
        self.assertEqual([], cluster.writes())
        self.assertEqual([], cluster.upgrades())

    def test_ready_kind_nodes_get_no_node_commands_and_the_upgrade_runs(self) -> None:
        cluster, context, refused = self.reconfigure("kind-t", "pod-profile", two_nodes(profile=True))
        self.assertFalse(refused)
        self.assertEqual([], cluster.writes())
        self.assertEqual({}, context.choice_asked)
        self.assertEqual(1, len(cluster.upgrades()))

    def test_a_cluster_that_is_not_kind_asks_whether_the_nodes_have_it(self) -> None:
        cluster, context, refused = self.reconfigure("dev-context", "pod-profile", {}, yes=False)
        self.assertTrue(refused)
        self.assertIn("nodes_have_profile", context.choice_asked)
        self.assertEqual([], cluster.upgrades())
        cluster, context, refused = self.reconfigure("dev-context", "pod-profile", {}, yes=True)
        self.assertFalse(refused)
        self.assertEqual(1, len(cluster.upgrades()))

    def test_the_job_answer_touches_no_node_and_asks_no_node_question(self) -> None:
        for name in ("kind-t", "dev-context"):
            with self.subTest(context=name):
                cluster, context, refused = self.reconfigure(name, "job", two_nodes())
                self.assertFalse(refused)
                self.assertEqual([], cluster.writes())
                self.assertEqual({}, context.choice_asked)
                self.assertEqual(["status", "get", "get", "upgrade"], [next(word for word in ("status", "get", "upgrade") if word in call) for call in cluster.calls if call[0] == "helm"])
                self.assertEqual([], [call for call in cluster.calls if call[0] != "helm" and not (call[0] == "kubectl" and "exec" in call[:5])])


if __name__ == "__main__":
    unittest.main()
