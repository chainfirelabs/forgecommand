"""FC-41.4b3a (contract D10): the agent-program host action.

Fakes only: a fake ``kubectl`` and ``helm`` on a scratch PATH, a fake ``forgecommand`` for the pod wizard's read-only check, and scratch folders.  No cluster, no network, no port.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import agent_program_receive as apr
from forgecommand import cli
from forgecommand import setup_kubernetes as sk
from forgecommand.setup_kubernetes import POD_ANSWERS_SCRIPT
from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests import test_fc414a3a_setup_kubernetes as k
from tests import wizard_fakes as fakes

PROGRAM = b"#!/bin/sh\necho agent\n"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Scratch(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / "root"
        self.root.mkdir(mode=0o700)
        self.folder = self.root / apr.FOLDER_NAME
        self.target = self.folder / apr.PROGRAM_NAME


class ReceiveTests(Scratch):
    def receive(self, data: bytes, *, digest: str | None = None, size: int | None = None) -> Path:
        return apr.receive(self.root, io.BytesIO(data), expected_sha256=digest or sha(data), expected_size=len(data) if size is None else size)

    def leftovers(self) -> list[str]:
        return sorted(p.name for p in self.folder.iterdir() if p.name != apr.PROGRAM_NAME) if self.folder.exists() else []

    def test_a_good_program_is_written_private_and_runnable(self) -> None:
        written = self.receive(PROGRAM)
        self.assertEqual(self.target, written)
        self.assertEqual(PROGRAM, self.target.read_bytes())
        self.assertEqual(0o700, stat.S_IMODE(self.target.stat().st_mode))
        self.assertEqual(0o700, stat.S_IMODE(self.folder.stat().st_mode))
        self.assertEqual([], self.leftovers())

    def test_a_looser_existing_folder_is_made_private(self) -> None:
        self.folder.mkdir(mode=0o755)
        self.folder.chmod(0o755)
        self.receive(PROGRAM)
        self.assertEqual(0o700, stat.S_IMODE(self.folder.stat().st_mode))

    def test_a_wrong_digest_writes_nothing_and_keeps_the_old_program(self) -> None:
        self.receive(PROGRAM)
        with self.assertRaises(apr.Refused) as raised:
            self.receive(b"other bytes", digest=sha(b"different"))
        self.assertEqual("AGENT_DIGEST_MISMATCH", raised.exception.code)
        self.assertEqual(PROGRAM, self.target.read_bytes())
        self.assertEqual([], self.leftovers())

    def test_short_input_is_refused_and_the_temp_removed(self) -> None:
        self.receive(PROGRAM)
        with self.assertRaises(apr.Refused) as raised:
            self.receive(PROGRAM[:5], digest=sha(PROGRAM), size=len(PROGRAM))
        self.assertEqual("AGENT_TOO_SHORT", raised.exception.code)
        self.assertEqual(PROGRAM, self.target.read_bytes())
        self.assertEqual([], self.leftovers())

    def test_long_input_is_refused_and_not_all_of_it_is_read(self) -> None:
        stream = io.BytesIO(PROGRAM + b"x" * 100)
        with self.assertRaises(apr.Refused) as raised:
            apr.receive(self.root, stream, expected_sha256=sha(PROGRAM), expected_size=len(PROGRAM))
        self.assertEqual("AGENT_TOO_LONG", raised.exception.code)
        self.assertFalse(self.target.exists())
        self.assertEqual([], self.leftovers())
        self.assertLessEqual(stream.tell(), len(PROGRAM) + 1)

    def test_a_symlink_at_the_destination_is_refused_and_not_followed(self) -> None:
        self.folder.mkdir(mode=0o700)
        victim = self.base / "victim"
        victim.write_text("keep")
        self.target.symlink_to(victim)
        with self.assertRaises(apr.Refused) as raised:
            self.receive(PROGRAM)
        self.assertEqual("AGENT_DESTINATION", raised.exception.code)
        self.assertEqual("keep", victim.read_text())
        self.assertTrue(self.target.is_symlink())
        self.assertEqual([], self.leftovers())

    def test_a_symlink_at_the_folder_is_refused_and_not_followed(self) -> None:
        elsewhere = self.base / "elsewhere"
        elsewhere.mkdir()
        self.folder.symlink_to(elsewhere)
        with self.assertRaises(apr.Refused) as raised:
            self.receive(PROGRAM)
        self.assertEqual("AGENT_FOLDER", raised.exception.code)
        self.assertEqual([], list(elsewhere.iterdir()))

    def test_bad_stated_digest_or_size_is_refused_before_anything_is_made(self) -> None:
        for digest, size in (("ABC", 5), ("g" * 64, 5), (sha(b"x").upper(), 5), (sha(b"x"), 0), (sha(b"x"), -1), (sha(b"x"), apr.MAX_PROGRAM_BYTES + 1)):
            with self.subTest(digest=digest[:6], size=size), self.assertRaises(apr.Refused):
                apr.receive(self.root, io.BytesIO(b"xxxxx"), expected_sha256=digest, expected_size=size)
        self.assertFalse(self.folder.exists())

    def test_a_good_program_replaces_the_old_one(self) -> None:
        self.receive(PROGRAM)
        newer = b"#!/bin/sh\necho newer\n"
        self.receive(newer)
        self.assertEqual(newer, self.target.read_bytes())

    def run_cli(self, data: bytes, *extra: str) -> tuple[int, str]:
        out = io.StringIO()
        stdin = mock.Mock(buffer=io.BytesIO(data))
        with mock.patch.object(sys, "stdin", stdin), contextlib.redirect_stdout(out):
            code = cli.main(["--root", str(self.root), "--json", "setup", "receive-agent-program", *extra])
        return code, out.getvalue()

    def test_the_command_answers_one_json_line(self) -> None:
        code, out = self.run_cli(PROGRAM, "--sha256", sha(PROGRAM), "--size", str(len(PROGRAM)))
        self.assertEqual(0, code, out)
        self.assertEqual(1, len(out.strip().splitlines()))
        self.assertEqual({"status": "RECEIVED", "path": str(self.target), "size": len(PROGRAM), "sha256": sha(PROGRAM)}, json.loads(out))

    def test_the_command_refuses_with_exit_one_and_plain_words(self) -> None:
        code, out = self.run_cli(PROGRAM, "--sha256", sha(b"other"), "--size", str(len(PROGRAM)))
        self.assertEqual(1, code)
        self.assertIn("SHA-256", json.loads(out)["error"]["message"])
        self.assertFalse(self.target.exists())


# ----------------------------------------------------------------------------- the pod wizard's step

FAKE_FORGECOMMAND = r'''#!{python}
import json, os, sys
args = sys.argv[1:]
if args[:2] == ["doctor", "--prerequisites"]:
    program = args[args.index("--agent-program") + 1] if "--agent-program" in args else ""
    ok = bool(program) and os.path.isfile(program) and os.access(program, os.X_OK)
    print(json.dumps({{"checks": [{{"check_id": "prerequisites.agent_program", "status": "HEALTHY" if ok else "BLOCKED",
                                    "reason": "found" if ok else "Not found or cannot be run: " + program, "remediation": None if ok else "install one"}}]}}))
    sys.exit(0)
sys.stderr.write("unexpected " + " ".join(args))
sys.exit(2)
'''
HOST_LINE = "on your machine run `forgecommand setup kubernetes --resume`"


class PodStepTests(Scratch):
    def setUp(self) -> None:
        super().setUp()
        fakes.use_path_shim(self)
        self.bin = self.base / "bin"
        self.bin.mkdir()
        fake = self.bin / "forgecommand"
        fake.write_text(FAKE_FORGECOMMAND.format(python=sys.executable))
        fake.chmod(0o755)
        self.state_root = self.base / "wizard-state"

    def env(self, **more: str) -> dict[str, str]:
        return {"PATH": str(self.bin), "HOME": str(self.base), "FORGECOMMAND_ROOT": str(self.root), "TERM": "dumb", **more}

    def pod_env(self) -> dict[str, str]:
        return self.env(FORGECOMMAND_CONTAINER="1", FORGECOMMAND_KUBERNETES="1")

    def run_step(self, env: dict[str, str], **inputs: object) -> tuple[int, str]:
        """At a (faked) terminal: an empty reply takes the step's suggestion, a typed one is ``inputs["agent_program"]``, and the failure menu is answered with exit."""
        typed = str(inputs.get("agent_program", ""))
        out = io.StringIO()
        session = sw.Session(steps=steps_module.prerequisite_steps()[3:], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.state_root,
                             runner=sw.CommandRunner(env), answers=None, interactive=True, read_line=lambda prompt: "3" if prompt.startswith("Choose ") else typed,
                             completion=lambda: sw.FactResult(True, "Test end."))
        return sw.run_wizard(session), out.getvalue()

    def run_from_file(self, env: dict[str, str], program: str) -> tuple[int, str]:
        """From an answers file a wrong program is not asked again (nobody is there to ask); the check reports it."""
        out = io.StringIO()
        answers = sw.Answers(confirmations={}, inputs={"agent-program": {"agent_program": program}})
        session = sw.Session(steps=steps_module.prerequisite_steps()[3:], look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.state_root,
                             runner=sw.CommandRunner(env), answers=answers, interactive=False, completion=lambda: sw.FactResult(True, "Test end."))
        return sw.run_wizard(session), out.getvalue()

    def recorded(self) -> dict[str, object]:
        return json.loads((self.state_root / "wizard.json").read_text())

    def test_the_pod_with_no_program_hands_off_with_the_named_action_and_no_command(self) -> None:
        code, text = self.run_step(self.pod_env())
        self.assertEqual(1, code, text)
        self.assertEqual("agent-program", self.recorded()["pending_host_action"])
        self.assertIn(HOST_LINE, text)
        self.assertIn("no agent command-line tool", text)
        for word in ("kubectl", "helm", "docker", "sudo"):
            self.assertNotIn(word, text.lower())

    def test_the_pod_with_a_program_in_place_is_done(self) -> None:
        apr.receive(self.root, io.BytesIO(PROGRAM), expected_sha256=sha(PROGRAM), expected_size=len(PROGRAM))
        code, text = self.run_step(self.pod_env())
        self.assertEqual(0, code, text)
        self.assertNotIn("pending_host_action", self.recorded())

    def test_a_program_the_person_names_themselves_does_not_hand_off(self) -> None:
        code, text = self.run_from_file(self.pod_env(), str(self.base / "nowhere"))
        self.assertEqual(1, code, text)
        self.assertNotIn("pending_host_action", self.recorded() if (self.state_root / "wizard.json").exists() else {})

    def test_container_mode_is_unchanged(self) -> None:
        code, text = self.run_step(self.env(FORGECOMMAND_CONTAINER="1"))
        self.assertEqual(1, code, text)
        self.assertNotIn("pending_host_action", self.recorded() if (self.state_root / "wizard.json").exists() else {})
        self.assertNotIn(apr.FOLDER_NAME, text)
        self.assertIn("/usr/local/bin/omp", text)

    def test_host_mode_is_unchanged(self) -> None:
        code, text = self.run_from_file(self.env(), "agent-tool")     # host mode suggests nothing, so a name is given
        self.assertEqual(1, code, text)
        self.assertNotIn(apr.FOLDER_NAME, text)
        self.assertNotIn("/usr/local/bin/omp", text)
        self.assertNotIn("pending_host_action", self.recorded() if (self.state_root / "wizard.json").exists() else {})

    def test_the_resume_record_carries_the_new_action(self) -> None:
        sw.write_record(self.state_root, sw.ResumeRecord(reached_step="agent-program", digests={}, pending_host_action="agent-program"))
        self.assertEqual("agent-program", sw.read_record(self.state_root).pending_host_action)
        out, err = io.StringIO(), io.StringIO()
        self.assertEqual(0, sw.pending_host_action(state_root=str(self.state_root), out=out, err=err, env={}))
        self.assertEqual({"pending_host_action": "agent-program"}, json.loads(out.getvalue()))


# ----------------------------------------------------------------------------- the host half

FRONT = r'''#!{python}
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
if "receive-agent-program" in args:
    fake = Path(os.environ["FAKE_DIR"])
    with open(fake / "argv.log", "a") as handle:
        handle.write(json.dumps(["kubectl", *args]) + "\n")
    if not (fake / "rcv_noread").exists():
        import hashlib
        data = sys.stdin.buffer.read()
        (fake / "rcv_stdin.json").write_text(json.dumps({{"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}}))
    default = json.dumps({{"status": "RECEIVED", "path": "/var/lib/forgecommand/agent-program/agent", "size": int(args[args.index("--size") + 1]), "sha256": args[args.index("--sha256") + 1]}})
    path = fake / "rcv_out"
    sys.stdout.write((path.read_text() if path.exists() else default) + "\n")
    rc = fake / "rcv_rc"
    sys.exit(int(rc.read_text()) if rc.exists() else 0)
os.execv({real!r}, ["kubectl", *args])
'''


class HostTests(k.Case):
    CONFIRM = k.HostActionTests.CONFIRM

    def setUp(self) -> None:
        k.Case.setUp(self)
        self.attached: list[list[str]] = []
        self.attach_code = 0
        self.kube = str(Path(self.tmp.name) / "kube")
        self.run_setup(self.answers(confirm=("cluster-context", "cluster-namespace")))
        self.put("sts_stamp", json.loads((self.state / "release-stamp.json").read_text())["stamp"])
        self.put("release", "deployed")
        (self.fake / "real").mkdir()
        real = self.fake / "real" / "kubectl"
        (self.fake / "kubectl").rename(real)
        front = self.fake / "kubectl"
        front.write_text(FRONT.format(python=sys.executable, real=str(real)))
        front.chmod(0o755)
        (self.fake / "argv.log").unlink()
        self.program = Path(self.tmp.name) / "my-agent"
        self.program.write_bytes(PROGRAM)
        self.program.chmod(0o755)

    fake_attach = k.HostActionTests.fake_attach
    go = k.HostActionTests.go

    def sending(self, source: Path | str | None = None, **extra) -> tuple[int, str, str]:
        inputs = {"cluster-host-action": {"agent_program_source": str(source or self.program)}}
        return self.go('{"pending_host_action": "agent-program"}', inputs=inputs, **extra)

    def streams(self) -> list[list[str]]:
        return [call for call in self.programs("kubectl") if "receive-agent-program" in call]

    def test_the_exact_argv_is_streamed_after_a_yes_and_the_digest_is_shown(self) -> None:
        code, out, err = self.sending()
        text = out + err
        self.assertIn("The program is stored in the pod.", text)
        (call,) = self.streams()
        self.assertEqual(["exec", "-i", "-n", "forge", "forgecommand-0", "-c", "forgecommand", "--", "forgecommand", "--root", "/var/lib/forgecommand", "--json", "setup",
                          "receive-agent-program", "--sha256", sha(PROGRAM), "--size", str(len(PROGRAM))], call[5:])
        self.assertEqual(["--kubeconfig", self.kube, "--context", "dev-context"], call[1:5])
        self.assertEqual({"sha256": sha(PROGRAM), "size": len(PROGRAM)}, json.loads((self.fake / "rcv_stdin.json").read_text()))
        self.assertIn(sha(PROGRAM), text)
        self.assertIn(f"{len(PROGRAM)} bytes", text)
        self.assertIn("will run this program as the agent tool", text)
        self.assertEqual([], [c for c in self.log() if c[0] == "helm" and c[5] in ("install", "upgrade", "uninstall", "rollback")])
        for call in self.log():
            self.assertNotIn("scale", call)                   # the controller is never stopped
            # No shell wraps the agent program.  The one shell the host starts in the pod is the setup wizard's own answers-file streaming (POD_ANSWERS_SCRIPT, P3); it never carries the program.
            if "sh" in call[5:]:
                self.assertEqual(["sh", "-c", POD_ANSWERS_SCRIPT], call[call.index("sh"):], call)
                self.assertNotIn("receive-agent-program", call)

    def test_no_at_the_confirmation_streams_nothing(self) -> None:
        code, out, err = self.sending(confirm=("cluster-context", "cluster-namespace", "cluster-release"))
        self.assertNotEqual(0, code)
        self.assertEqual([], self.streams())
        self.assertFalse((self.fake / "rcv_stdin.json").exists())
        self.assertIn("resume", (out + err).lower())

    def test_unsuitable_files_are_refused_before_the_cluster_is_touched(self) -> None:
        base = Path(self.tmp.name)
        plain = base / "plain"
        plain.write_bytes(PROGRAM)
        plain.chmod(0o644)
        link = base / "link"
        link.symlink_to(self.program)
        empty = base / "empty"
        empty.write_bytes(b"")
        empty.chmod(0o755)
        for name, source in (("not runnable", plain), ("a symlink", link), ("a folder", base), ("missing", base / "missing"), ("empty", empty)):
            with self.subTest(name):
                code, out, err = self.sending(source)
                self.assertNotEqual(0, code)
                self.assertIn("no program was copied", out + err)
                self.assertEqual([], self.streams())

    def test_over_the_cap_is_refused(self) -> None:
        with mock.patch.object(apr, "MAX_PROGRAM_BYTES", 4):
            code, out, err = self.sending()
        self.assertNotEqual(0, code)
        self.assertIn("no program was copied", out + err)
        self.assertEqual([], self.streams())

    def test_a_pod_refusal_is_plain_and_names_the_resume_command(self) -> None:
        self.put("rcv_out", json.dumps({"error": {"code": "AGENT_DIGEST_MISMATCH", "message": "The bytes received do not match."}}))
        self.put("rcv_rc", "1")
        code, out, err = self.sending()
        self.assertNotEqual(0, code)
        self.assertIn("did not keep the program", out + err)
        self.assertIn("AGENT_DIGEST_MISMATCH", out + err)
        self.assertIn("forgecommand setup kubernetes --resume", out + err)

    def test_bad_pod_answers_are_refused(self) -> None:
        good = {"status": "RECEIVED", "path": "/var/lib/forgecommand/agent-program/agent", "size": len(PROGRAM), "sha256": sha(PROGRAM)}
        for label, body in (("not json", "hello"), ("wrong status", json.dumps({**good, "status": "OK"})), ("wrong path", json.dumps({**good, "path": "/tmp/agent"})),
                            ("wrong size", json.dumps({**good, "size": 1})), ("wrong digest", json.dumps({**good, "sha256": "0" * 64})),
                            ("extra key", json.dumps({**good, "more": 1})), ("a list", "[1]")):
            with self.subTest(label):
                self.put("rcv_out", body)
                code, out, err = self.sending()
                self.assertNotEqual(0, code, out + err)
                self.assertIn("not in the expected form", out + err)

    def test_the_host_actions_list_and_the_dispatch_know_the_name(self) -> None:
        self.assertIn("agent-program", sw.HOST_ACTIONS)
        self.put("pending", '{"pending_host_action": "agent-program"}')
        self.assertEqual("agent-program", sk.read_pending_action(sk.Cluster(kubeconfig=self.kube, context="dev-context", env=self.env), sk.Choices(namespace="forge")))

    def swapping_at_confirmation(self, swap) -> mock._patch:
        """Run ``swap`` after the person has been shown the file and just before the yes is read."""
        original = sw.StepContext.confirm_plan

        def confirm(context, question, **kwargs):
            if "Copy this program" in question:
                swap()
            return original(context, question, **kwargs)
        return mock.patch.object(sw.StepContext, "confirm_plan", confirm)

    def test_a_file_replaced_after_inspection_is_refused_and_nothing_is_streamed(self) -> None:
        other = Path(self.tmp.name) / "other"
        other.write_bytes(PROGRAM + b"x")
        other.chmod(0o755)

        def swap() -> None:
            os.replace(other, self.program)
        with self.swapping_at_confirmation(swap):
            code, out, err = self.sending()
        self.assertNotEqual(0, code)
        self.assertIn("changed after", out + err)
        self.assertEqual([], self.streams())
        self.assertFalse((self.fake / "rcv_stdin.json").exists())

    def test_a_fifo_swapped_in_after_inspection_is_refused_without_hanging(self) -> None:
        def swap() -> None:
            self.program.unlink()
            os.mkfifo(self.program, 0o755)
        with self.swapping_at_confirmation(swap):
            code, out, err = self.sending()
        self.assertNotEqual(0, code)
        self.assertIn("changed after", out + err)
        self.assertEqual([], self.streams())

    def test_every_host_action_has_exactly_one_handler(self) -> None:
        for name in sw.HOST_ACTIONS:
            with self.subTest(name):
                self.assertTrue(callable(sk.HOST_ACTION_HANDLERS.get(name)))
        self.assertEqual(set(sw.HOST_ACTIONS), set(sk.HOST_ACTION_HANDLERS))

    def test_an_unknown_action_is_refused_in_plain_words_and_not_marked_done(self) -> None:
        self.put("pending", '{"pending_host_action": "agent-program"}')
        with mock.patch.object(sk, "read_pending_action", return_value="made-up-action"):
            code, out, err = self.sending()
        self.assertNotEqual(0, code)
        self.assertIn("does not know how", out + err)
        self.assertIn("forgecommand setup kubernetes --resume", out + err)
        self.assertEqual([], self.streams())


if __name__ == "__main__":
    unittest.main()
