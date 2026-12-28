"""FC-41.4 UN1 slice 5b: the node step for a cluster this setup cannot reach, and the plain message for a pod that fails on a missing profile.

Fakes only (the fake cluster and context of the 5a test module); no cluster, engine, network or port is reached.
"""
from __future__ import annotations

import tests.test_fc414un1_kind_node_profile as base
from forgecommand import setup_kubernetes as sk
from forgecommand import setup_kubernetes_nodes as nodes
from forgecommand.setup_wizard import WizardError

STEP = "cluster-node-profile"
EVENT = 'Error: failed to create containerd container: cannot load seccomp profile "/var/lib/kubelet/seccomp/forgecommand/check-sandbox.json": no such file or directory\n'


class EventCluster(base.FakeCluster):
    """Answers the events read and the release commands from tables."""

    def __init__(self, *args, events: str = "", **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.events = events

    def run(self, argv):
        argv = list(argv)
        if "events" in argv and not self.fail:
            self.calls.append(argv)
            return 0, self.events, ""
        return super().run(argv)


class NodeStepTests(base.Base):
    def real(self) -> base.FakeCluster:
        return base.FakeCluster("dev-context", {})

    def test_it_shows_the_file_the_digest_and_the_one_command_then_a_yes_is_done(self) -> None:
        cluster = self.real()
        step = self.step(cluster, STEP)
        self.assertFalse(step.check(base.FakeContext()).done)
        context = base.FakeContext(yes=True)
        step.act(context)
        self.assertFalse(context.choice_asked["nodes_have_profile"])                 # the default is no
        text = " ".join(context.said)
        self.assertIn(str(self.profile), text)
        self.assertIn(base.PROFILE_DIGEST, text)
        self.assertEqual([f"sudo install -D -m 0644 {self.profile} {base.NODE_FILE}"], context.commands)
        self.assertEqual([], cluster.calls)                                          # real nodes are never reached
        self.assertTrue(step.check(base.FakeContext()).done)

    def test_a_no_is_a_plain_refusal_naming_resume_and_checks_only(self) -> None:
        step = self.step(self.real(), STEP)
        with self.assertRaises(WizardError) as caught:
            step.act(base.FakeContext(yes=False))
        self.assertIn(sk.RESUME_COMMAND, str(caught.exception))
        self.assertIn("job (checks only)", str(caught.exception))
        self.assertFalse(step.check(base.FakeContext()).done)

    def test_kind_and_job_are_already_done_and_ask_nothing(self) -> None:
        for cluster, sandbox in ((base.FakeCluster("kind-t", base.two_nodes()), "pod-profile"), (self.real(), "job")):
            with self.subTest(context=cluster.context, sandbox=sandbox):
                step = self.step(cluster, STEP, sandbox)
                context = base.FakeContext(yes=True)
                self.assertTrue(step.check(context).done)
                step.act(context)
                self.assertEqual({}, context.choice_asked)

    def test_a_real_cluster_does_not_get_the_kind_step_work(self) -> None:
        cluster = self.real()
        self.assertTrue(self.step(cluster, "cluster-kind-node-profile").check(base.FakeContext()).done)
        self.assertEqual([], cluster.calls)

    def test_the_step_sits_right_after_the_kind_step(self) -> None:
        names = [step.name for step in sk.kubernetes_steps(self.real(), sk.Choices(chart=str(self.chart)))]
        self.assertEqual(names.index("cluster-kind-node-profile") + 1, names.index(STEP))
        self.assertEqual(names.index(STEP) + 1, names.index("cluster-release"))

    def test_the_install_command_quotes_each_part(self) -> None:
        self.assertEqual(f"sudo install -D -m 0644 '/a b/x.json' {nodes.NODE_PROFILE_PATH}", nodes.node_install_command(base.Path("/a b/x.json")))


class MissingProfileTests(base.Base):
    def test_event_text_naming_the_profile_gives_the_plain_message(self) -> None:
        cluster = EventCluster("dev-context", {}, events=EVENT)
        choices = sk.Choices(namespace="forge", sandbox="pod-profile")
        note = sk.missing_profile_note(cluster, choices)
        self.assertIn(sk.NODE_PROFILE_STEP, note)
        self.assertIn(sk.RESUME_COMMAND, note)
        self.assertIn(["kubectl", "--context", "dev-context", "get", "events", "-n", "forge"], [call[:7] for call in cluster.calls])

    def test_other_events_the_job_answer_and_a_failed_read_give_nothing(self) -> None:
        other = "Back-off restarting failed container\nFailed to pull image\n"
        for events, sandbox in ((other, "pod-profile"), ("", "pod-profile"), (EVENT, "job")):
            with self.subTest(events=events[:10], sandbox=sandbox):
                self.assertEqual("", sk.missing_profile_note(EventCluster("c", {}, events=events), sk.Choices(namespace="forge", sandbox=sandbox)))
        cluster = EventCluster("c", {}, events=EVENT)
        cluster.fail[("kubectl",)] = (1, "forbidden")
        self.assertEqual("", sk.missing_profile_note(cluster, sk.Choices(namespace="forge", sandbox="pod-profile")))

    def test_the_wizard_text_names_the_pod_profile_answer(self) -> None:
        from forgecommand.doctor_prerequisites import AGENT_SANDBOX_REASON
        self.assertIn("choose pod-profile", AGENT_SANDBOX_REASON)
        self.assertNotIn("known limits", AGENT_SANDBOX_REASON)


if __name__ == "__main__":
    import unittest
    unittest.main()
